/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 */

//! In-memory UnifOMR detection-key pool.
//!
//! A process restart drops every handle (clients re-upload). Entries are not
//! written to sled. Handles and key bytes are never logged.

use rand::TryRngCore;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Concurrent pooled handles. Expired rows are removed on insert and on lookup.
pub const MAX_DETECTION_KEY_HANDLES: usize = 4096;

/// Retained parsed key bytes across all handles. One UnifOMR parsed key is
/// ~64 MiB (~30 MiB on the wire), so the handle cap alone would allow hundreds
/// of GiB. A full pool evicts LRU entries or falls back to per-request digests.
pub const MAX_DETECTION_POOL_BYTES: u64 = 8 << 30;

/// Same horizon as OMR clue hints.
#[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
pub const DETECTION_KEY_TTL_SECS: u64 = 86_400;

/// Full-map expiry sweep interval. Lookup also expires the requested handle
/// immediately, and insert always sweeps.
const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// Maximum pooled detection-key handles retained concurrently for one peer IP.
#[cfg_attr(not(any(test, feature = "unifomr")), allow(dead_code))]
pub const MAX_DETECTION_HANDLES_PER_PEER: usize = 2;

/// Approximate parsed RAM size of one UnifOMR detection key (~64 MiB).
#[cfg(feature = "unifomr")]
pub const ESTIMATED_PARSED_KEY_BYTES: u64 = 64 * 1024 * 1024;

/// Validated detection key retained for later `GetUnifOmrDigestFromPool` calls.
///
/// With `--features unifomr`, parsed BFV-NTT polynomials are retained in
/// `parsed_keys` so repeat digest requests skip key deserialization and NTT.

#[derive(Clone)]
pub struct PooledDetectionKey {
    pub keys: Vec<Arc<Vec<u8>>>,
    #[cfg(feature = "unifomr")]
    pub parsed_keys: Vec<Arc<crate::unifomr::ParsedDetectionKey>>,
    #[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
    pub network_byte: u8,
    #[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
    pub expires_unix: u64,
    #[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
    pub byte_length: usize,
}

#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(not(any(test, feature = "unifomr")), allow(dead_code))]
pub enum PoolReject {
    Full,
    TooLarge,
    Empty,
}

pub struct DetectionKeyPool {
    entries: HashMap<[u8; 32], PooledDetectionKey>,
    #[cfg_attr(not(any(test, feature = "unifomr")), allow(dead_code))]
    peers: HashMap<[u8; 32], [u8; 32]>,
    #[cfg_attr(not(any(test, feature = "unifomr")), allow(dead_code))]
    peer_pepper: [u8; 32],
    #[cfg_attr(not(any(test, feature = "unifomr")), allow(dead_code))]
    lru_order: std::collections::VecDeque<[u8; 32]>,
    #[cfg_attr(not(any(test, feature = "unifomr")), allow(dead_code))]
    max_handles: usize,
    #[cfg_attr(not(any(test, feature = "unifomr")), allow(dead_code))]
    max_total_bytes: u64,
    total_bytes: u64,
    last_sweep: Instant,
}

#[cfg_attr(not(any(test, feature = "unifomr")), allow(dead_code))]
fn hash_pool_peer_ip(pepper: &[u8; 32], peer: std::net::IpAddr) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(pepper);
    match peer {
        std::net::IpAddr::V4(v4) => {
            hasher.update(&[4]);
            hasher.update(&v4.octets());
        }
        std::net::IpAddr::V6(v6) => {
            hasher.update(&[6]);
            hasher.update(&v6.octets());
        }
    }
    *hasher.finalize().as_bytes()
}

fn retained_bytes(key: &PooledDetectionKey) -> u64 {
    #[cfg(feature = "unifomr")]
    if !key.parsed_keys.is_empty() {
        return key
            .parsed_keys
            .iter()
            .map(|k| k.approx_bytes() as u64)
            .sum();
    }
    let raw: u64 = key.keys.iter().map(|k| k.len() as u64).sum();
    raw.max(key.byte_length as u64)
}

impl DetectionKeyPool {
    pub fn new() -> Self {
        Self::with_limits(MAX_DETECTION_KEY_HANDLES, MAX_DETECTION_POOL_BYTES)
    }

    #[cfg(test)]
    pub fn with_capacity(max_handles: usize) -> Self {
        Self::with_limits(max_handles, MAX_DETECTION_POOL_BYTES)
    }

    pub fn with_limits(max_handles: usize, max_total_bytes: u64) -> Self {
        let mut peer_pepper = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut peer_pepper);
        Self {
            entries: HashMap::new(),
            peers: HashMap::new(),
            peer_pepper,
            lru_order: std::collections::VecDeque::new(),
            max_handles: max_handles.max(1),
            max_total_bytes,
            total_bytes: 0,
            last_sweep: Instant::now(),
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }

    /// Insert a validated key. Sweeps expired rows first.
    ///
    /// The handle is 32 bytes from the OS RNG. It is not derived from the key.
    #[cfg(test)]
    pub fn insert(
        &mut self,
        key: PooledDetectionKey,
        max_key_bytes: usize,
        now_unix: u64,
    ) -> Result<[u8; 32], PoolReject> {
        self.sweep_expired(now_unix);
        if key.keys.is_empty() || key.keys.iter().any(|k| k.is_empty()) {
            return Err(PoolReject::Empty);
        }
        if key.byte_length > max_key_bytes || key.keys.iter().any(|k| k.len() > max_key_bytes) {
            return Err(PoolReject::TooLarge);
        }
        let bytes = retained_bytes(&key);
        if self.entries.len() >= self.max_handles
            || self.total_bytes.saturating_add(bytes) > self.max_total_bytes
        {
            return Err(PoolReject::Full);
        }
        let mut handle = [0u8; 32];
        for _ in 0..8 {
            rand::rngs::OsRng
                .try_fill_bytes(&mut handle)
                .expect("os rng");
            if !self.entries.contains_key(&handle) {
                break;
            }
        }
        if let Some(old) = self.entries.insert(handle, key) {
            self.total_bytes = self.total_bytes.saturating_sub(retained_bytes(&old));
        }
        self.lru_order.push_back(handle);
        self.total_bytes = self.total_bytes.saturating_add(bytes);
        Ok(handle)
    }

    #[cfg_attr(not(any(test, feature = "unifomr")), allow(dead_code))]
    pub fn can_accept_for_peer(
        &mut self,
        byte_length: usize,
        max_key_bytes: usize,
        now_unix: u64,
    ) -> Result<(), PoolReject> {
        self.sweep_expired(now_unix);
        if byte_length == 0 {
            return Err(PoolReject::Empty);
        }
        if byte_length > max_key_bytes {
            return Err(PoolReject::TooLarge);
        }
        if byte_length as u64 > self.max_total_bytes {
            return Err(PoolReject::Full);
        }
        Ok(())
    }

    #[cfg(feature = "unifomr")]
    pub fn can_accept_parsed_bytes(
        &mut self,
        raw_bytes: usize,
        estimated_parsed_bytes: u64,
        max_raw_bytes: usize,
        now_unix: u64,
    ) -> Result<(), PoolReject> {
        self.can_accept_for_peer(raw_bytes, max_raw_bytes, now_unix)?;
        if estimated_parsed_bytes > self.max_total_bytes {
            return Err(PoolReject::Full);
        }
        Ok(())
    }

    /// Insert a validated detection key for `peer`, enforcing both per-peer and
    /// global handle/byte limits.
    ///
    /// # Public UnifOMR Operator Tradeoff (Global LRU Eviction)
    ///
    /// Each peer (grouped by IPv4 address or IPv6 `/64` prefix at the gRPC layer)
    /// may retain at most [`MAX_DETECTION_HANDLES_PER_PEER`] handles so one source
    /// cannot monopolize the pool. Once the global handle cap (`max_handles`) or
    /// RAM budget (`max_total_bytes`, default 8 GiB ≈ 128 parsed ~64 MiB keys) is
    /// reached, new registrations evict globally least-recently-used handles across
    /// all peers rather than rejecting new arrivals.
    ///
    /// This prevents permanent pool lockout by idle handles, at the tradeoff that
    /// sustained distributed churn from many distinct source IPs (e.g., a botnet or
    /// fast-rotating Tor exits) can evict idle honest handles early, forcing those
    /// wallets to re-upload their ~30 MiB detection key on the next
    /// `GetUnifOmrDigestFromPool` (`NOT_FOUND`). Public UnifOMR operators should
    /// size `detection_pool_mib` / `detection_pool_handles` for active wallet
    /// concurrency and pair the pool with `omr_rate_limit_per_min` plus upstream
    /// L4/edge rate limiting (see `docs/deploy-hardening.md`).
    #[cfg_attr(not(any(test, feature = "unifomr")), allow(dead_code))]
    pub fn insert_for_peer(
        &mut self,
        peer: std::net::IpAddr,
        key: PooledDetectionKey,
        max_key_bytes: usize,
        now_unix: u64,
    ) -> Result<[u8; 32], PoolReject> {
        self.sweep_expired(now_unix);
        #[cfg(feature = "unifomr")]
        let has_key_data = !key.keys.is_empty() || !key.parsed_keys.is_empty();
        #[cfg(not(feature = "unifomr"))]
        let has_key_data = !key.keys.is_empty();
        if !has_key_data || key.keys.iter().any(|k| k.is_empty()) {
            return Err(PoolReject::Empty);
        }
        if key.byte_length == 0
            || key.byte_length > max_key_bytes
            || key.keys.iter().any(|k| k.len() > max_key_bytes)
        {
            return Err(PoolReject::TooLarge);
        }
        let bytes = retained_bytes(&key);
        if bytes > self.max_total_bytes {
            return Err(PoolReject::Full);
        }
        let peer_hash = hash_pool_peer_ip(&self.peer_pepper, peer);
        // Evict this peer's oldest handle if they already hold the per-peer maximum.
        while self.peers.values().filter(|&&p| p == peer_hash).count()
            >= MAX_DETECTION_HANDLES_PER_PEER
        {
            let pos = self
                .lru_order
                .iter()
                .position(|h| self.peers.get(h) == Some(&peer_hash));
            match pos.and_then(|i| self.lru_order.remove(i)) {
                Some(h) => self.remove_handle(&h),
                None => break,
            }
        }
        // Evict global LRU handles to stay within handle/byte capacity instead of
        // permanently locking out new peers (tradeoff: under high distributed IP
        // churn, idle handles may be evicted early and require client re-upload;
        // see method doc comment and `docs/security-threat-model.md`).
        while self.entries.len() >= self.max_handles
            || self.total_bytes.saturating_add(bytes) > self.max_total_bytes
        {
            match self.lru_order.pop_front() {
                Some(h) => self.remove_handle(&h),
                None => return Err(PoolReject::Full),
            }
        }
        let mut handle = [0u8; 32];
        for _ in 0..8 {
            rand::rngs::OsRng
                .try_fill_bytes(&mut handle)
                .expect("os rng");
            if !self.entries.contains_key(&handle) {
                break;
            }
        }
        if let Some(old) = self.entries.insert(handle, key) {
            self.total_bytes = self.total_bytes.saturating_sub(retained_bytes(&old));
        }
        self.peers.insert(handle, peer_hash);
        self.lru_order.push_back(handle);
        self.total_bytes = self.total_bytes.saturating_add(bytes);
        Ok(handle)
    }

    #[cfg_attr(not(any(test, feature = "unifomr")), allow(dead_code))]
    fn remove_handle(&mut self, handle: &[u8; 32]) {
        if let Some(old) = self.entries.remove(handle) {
            self.total_bytes = self.total_bytes.saturating_sub(retained_bytes(&old));
        }
        self.peers.remove(handle);
    }

    /// Clone the entry if it is still live. Expired and unknown handles yield `None`.
    #[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
    pub fn lookup(&mut self, handle: &[u8; 32], now_unix: u64) -> Option<PooledDetectionKey> {
        if self.last_sweep.elapsed() >= SWEEP_INTERVAL {
            self.sweep_expired(now_unix);
        }
        enum Action {
            Hit(PooledDetectionKey),
            Expired,
            Missing,
        }
        let action = match self.entries.get(handle) {
            Some(entry) if entry.expires_unix > now_unix => Action::Hit(entry.clone()),
            Some(_) => Action::Expired,
            None => Action::Missing,
        };
        match action {
            Action::Hit(entry) => {
                if let Some(pos) = self.lru_order.iter().position(|h| h == handle) {
                    self.lru_order.remove(pos);
                }
                self.lru_order.push_back(*handle);
                Some(entry)
            }
            Action::Expired => {
                self.remove_handle(handle);
                if let Some(pos) = self.lru_order.iter().position(|h| h == handle) {
                    self.lru_order.remove(pos);
                }
                None
            }
            Action::Missing => None,
        }
    }

    fn sweep_expired(&mut self, now_unix: u64) {
        let mut freed = 0u64;
        let peers = &mut self.peers;
        self.entries.retain(|h, entry| {
            let live = entry.expires_unix > now_unix;
            if !live {
                freed = freed.saturating_add(retained_bytes(entry));
                peers.remove(h);
            }
            live
        });
        let entries = &self.entries;
        self.lru_order.retain(|h| entries.contains_key(h));
        self.total_bytes = self.total_bytes.saturating_sub(freed);
        self.last_sweep = Instant::now();
    }
}

impl Default for DetectionKeyPool {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg_attr(not(feature = "unifomr"), allow(dead_code))]
pub fn expiry_from_ttl(now_unix: u64, ttl_secs: u64) -> u64 {
    now_unix.saturating_add(ttl_secs.max(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_expiring(at: u64) -> PooledDetectionKey {
        PooledDetectionKey {
            keys: vec![Arc::new(vec![0xAB, 0xCD])],
            #[cfg(feature = "unifomr")]
            parsed_keys: Vec::new(),
            network_byte: 1,
            expires_unix: at,
            byte_length: 2,
        }
    }

    #[test]
    fn expired_handle_is_removed_on_lookup_and_missing_is_empty() {
        let mut pool = DetectionKeyPool::with_capacity(4);
        let handle = pool.insert(key_expiring(50), 1024, 0).unwrap();
        assert_eq!(handle.len(), 32);
        assert!(pool.lookup(&handle, 49).is_some());
        assert!(
            pool.lookup(&handle, 50).is_none(),
            "expires_unix is exclusive"
        );
        assert!(pool.lookup(&handle, 51).is_none());
        assert_eq!(pool.len(), 0);
        let unknown = [7u8; 32];
        assert!(pool.lookup(&unknown, 0).is_none());
    }

    #[test]
    fn insert_sweeps_expired_before_enforcing_the_cap() {
        let mut pool = DetectionKeyPool::with_capacity(1);
        let first = pool.insert(key_expiring(5), 1024, 0).unwrap();
        assert!(matches!(
            pool.insert(key_expiring(100), 1024, 1),
            Err(PoolReject::Full)
        ));
        let second = pool.insert(key_expiring(100), 1024, 10).unwrap();
        assert_ne!(first, second);
        assert!(pool.lookup(&first, 10).is_none());
        let live = pool.lookup(&second, 10).unwrap();
        assert_eq!(live.network_byte, 1);
        assert_eq!(live.byte_length, 2);
        assert_eq!(live.expires_unix, 100);
    }

    #[test]
    fn rejects_oversize_and_empty_keys() {
        let mut pool = DetectionKeyPool::with_capacity(2);
        let mut big = key_expiring(10);
        big.byte_length = 100;
        big.keys = vec![Arc::new(vec![1u8; 100])];
        assert!(matches!(pool.insert(big, 16, 0), Err(PoolReject::TooLarge)));
        let mut empty = key_expiring(10);
        empty.keys.clear();
        empty.byte_length = 0;
        assert!(matches!(pool.insert(empty, 16, 0), Err(PoolReject::Empty)));
    }

    #[test]
    fn byte_budget_rejects_until_expired_keys_are_swept() {
        let mut pool = DetectionKeyPool::with_limits(8, 3);
        let first = pool.insert(key_expiring(5), 1024, 0).unwrap();
        assert!(matches!(
            pool.insert(key_expiring(100), 1024, 1),
            Err(PoolReject::Full)
        ));
        assert!(pool.lookup(&first, 6).is_none());
        pool.insert(key_expiring(100), 1024, 6).unwrap();
        assert_eq!(pool.total_bytes, 2);
    }

    #[test]
    fn insert_for_peer_enforces_per_peer_cap_and_can_accept_for_peer() {
        let mut pool = DetectionKeyPool::with_limits(16, 1024);
        assert!(matches!(
            pool.can_accept_for_peer(0, 512, 0),
            Err(PoolReject::Empty)
        ));
        assert!(matches!(
            pool.can_accept_for_peer(600, 512, 0),
            Err(PoolReject::TooLarge)
        ));
        assert!(pool.can_accept_for_peer(2, 512, 0).is_ok());

        let peer: std::net::IpAddr = "192.0.2.10".parse().unwrap();
        let mut handles = Vec::new();
        for _ in 0..=MAX_DETECTION_HANDLES_PER_PEER {
            let handle = pool
                .insert_for_peer(peer, key_expiring(100), 512, 0)
                .unwrap();
            handles.push(handle);
        }
        assert_eq!(pool.len(), MAX_DETECTION_HANDLES_PER_PEER);
        assert!(
            pool.lookup(&handles[0], 0).is_none(),
            "oldest handle for the peer must be evicted once per-peer cap is exceeded"
        );
        for handle in &handles[1..] {
            assert!(pool.lookup(handle, 0).is_some());
        }
    }

    #[test]
    fn lookup_refreshes_lru_order() {
        let mut pool = DetectionKeyPool::with_limits(2, 1024);
        let peer1: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let peer2: std::net::IpAddr = "192.0.2.2".parse().unwrap();
        let peer3: std::net::IpAddr = "192.0.2.3".parse().unwrap();

        let h1 = pool
            .insert_for_peer(peer1, key_expiring(100), 512, 0)
            .unwrap();
        let h2 = pool
            .insert_for_peer(peer2, key_expiring(100), 512, 0)
            .unwrap();
        // Touch h1 so h2 becomes the least recently used handle.
        assert!(pool.lookup(&h1, 0).is_some());
        let h3 = pool
            .insert_for_peer(peer3, key_expiring(100), 512, 0)
            .unwrap();
        assert!(
            pool.lookup(&h1, 0).is_some(),
            "recently looked up h1 must survive eviction"
        );
        assert!(
            pool.lookup(&h2, 0).is_none(),
            "idle h2 must be evicted first"
        );
        assert!(pool.lookup(&h3, 0).is_some());
    }
}
