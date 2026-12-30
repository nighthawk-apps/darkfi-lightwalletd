/* This file is part of Nighthawk Apps (https://nighthawkapps.com)
 *
 * Copyright (C) 2026 Nighthawk Apps
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 */

//! In-memory UnifOMR sessions.
//!
//! A wallet uploads its detection and evaluation keys once and names them by
//! handle afterwards. A restart drops every session, and wallets upload again.
//! Sessions are not written to disk, and handles and keys are never logged.
//!
//! Each source address (IPv4, or IPv6 `/64`, as grouped by the caller) keeps at
//! most [`MAX_SESSIONS_PER_PEER`] sessions. When the pool is full, the least
//! recently used session of all goes. That way idle sessions cannot lock out
//! new wallets. The cost is that many addresses together can push out honest
//! sessions, whose wallets then upload their 31 MiB again. See
//! `docs/deploy-hardening.md` for sizing.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rand::{RngCore, TryRngCore};

/// Sessions one source address keeps at the same time.
pub const MAX_SESSIONS_PER_PEER: usize = 2;

/// Time between two searches for expired sessions. A lookup also checks the
/// session it finds.
const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

pub type SessionHandle = [u8; 32];

struct Entry<T> {
    value: Arc<T>,
    bytes: u64,
    peer: [u8; 32],
    expires_unix: u64,
}

/// Values by random handle, with an expiry time, a byte budget and a limit per
/// source address.
pub struct SessionPool<T> {
    entries: HashMap<SessionHandle, Entry<T>>,
    /// Least recently used first.
    order: VecDeque<SessionHandle>,
    /// Keys the hash of source addresses, so the pool holds none in the clear.
    pepper: [u8; 32],
    max_sessions: usize,
    max_bytes: u64,
    total_bytes: u64,
    last_sweep: Instant,
}

impl<T> SessionPool<T> {
    pub fn new(max_sessions: usize, max_bytes: u64) -> Self {
        let mut pepper = [0u8; 32];
        rand::rng().fill_bytes(&mut pepper);
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            pepper,
            max_sessions: max_sessions.max(1),
            max_bytes,
            total_bytes: 0,
            last_sweep: Instant::now(),
        }
    }

    /// Whether a value of `bytes` fits an empty pool.
    pub fn can_hold(&self, bytes: u64) -> bool {
        bytes <= self.max_bytes
    }

    /// Store a value and return its handle, or `None` when it can never fit or
    /// the system has no random bytes.
    pub fn insert(
        &mut self,
        peer: IpAddr,
        value: T,
        bytes: u64,
        expires_unix: u64,
        now_unix: u64,
    ) -> Option<SessionHandle> {
        self.sweep(now_unix);
        if !self.can_hold(bytes) {
            return None;
        }
        let mut handle = [0u8; 32];
        rand::rngs::OsRng.try_fill_bytes(&mut handle).ok()?;
        let peer = self.peer_id(peer);
        while self.entries.values().filter(|e| e.peer == peer).count() >= MAX_SESSIONS_PER_PEER {
            let oldest = self
                .order
                .iter()
                .find(|h| self.entries.get(*h).is_some_and(|e| e.peer == peer))
                .copied()?;
            self.remove(&oldest);
        }
        while self.entries.len() >= self.max_sessions
            || self.total_bytes.saturating_add(bytes) > self.max_bytes
        {
            let oldest = self.order.front().copied()?;
            self.remove(&oldest);
        }
        self.total_bytes += bytes;
        self.order.push_back(handle);
        self.entries.insert(
            handle,
            Entry {
                value: Arc::new(value),
                bytes,
                peer,
                expires_unix,
            },
        );
        Some(handle)
    }

    /// The live value of a handle. Expired and unknown handles look the same.
    pub fn get(&mut self, handle: &SessionHandle, now_unix: u64) -> Option<Arc<T>> {
        if self.last_sweep.elapsed() >= SWEEP_INTERVAL {
            self.sweep(now_unix);
        }
        let entry = self.entries.get(handle)?;
        if entry.expires_unix <= now_unix {
            self.remove(handle);
            return None;
        }
        let value = Arc::clone(&entry.value);
        self.order.retain(|h| h != handle);
        self.order.push_back(*handle);
        Some(value)
    }

    fn peer_id(&self, peer: IpAddr) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_keyed(&self.pepper);
        match peer {
            IpAddr::V4(ip) => hasher.update(&ip.octets()),
            IpAddr::V6(ip) => hasher.update(&ip.octets()),
        };
        *hasher.finalize().as_bytes()
    }

    fn remove(&mut self, handle: &SessionHandle) {
        if let Some(entry) = self.entries.remove(handle) {
            self.total_bytes -= entry.bytes;
        }
        self.order.retain(|h| h != handle);
    }

    fn sweep(&mut self, now_unix: u64) {
        let expired: Vec<_> = self
            .entries
            .iter()
            .filter(|(_, e)| e.expires_unix <= now_unix)
            .map(|(h, _)| *h)
            .collect();
        for handle in &expired {
            self.remove(handle);
        }
        self.last_sweep = Instant::now();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(n: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, n])
    }

    #[test]
    fn handles_expire_and_unknown_handles_are_missing() {
        let mut pool = SessionPool::new(4, 100);
        let handle = pool.insert(peer(1), "keys", 10, 50, 0).unwrap();
        assert_eq!(pool.get(&handle, 49).as_deref(), Some(&"keys"));
        assert!(pool.get(&handle, 50).is_none(), "expires_unix is exclusive");
        assert!(pool.get(&handle, 0).is_none(), "an expired session is gone");
        assert!(pool.get(&[7; 32], 0).is_none());
        assert_eq!((pool.entries.len(), pool.total_bytes), (0, 0));
        assert!(pool.order.is_empty());
    }

    #[test]
    fn one_peer_keeps_two_sessions() {
        let mut pool = SessionPool::new(16, 1000);
        let other = pool.insert(peer(2), 0, 10, 100, 0).unwrap();
        let handles: Vec<_> = (0..3)
            .map(|i| pool.insert(peer(1), i, 10, 100, 0).unwrap())
            .collect();
        assert!(pool.get(&handles[0], 0).is_none(), "the oldest one goes");
        assert!(pool.get(&handles[1], 0).is_some());
        assert!(pool.get(&handles[2], 0).is_some());
        assert!(pool.get(&other, 0).is_some());
        assert_eq!(pool.total_bytes, 30);
    }

    #[test]
    fn a_full_pool_drops_the_least_recently_used_session() {
        for (max_sessions, max_bytes) in [(2, 1000), (16, 25)] {
            let mut pool = SessionPool::new(max_sessions, max_bytes);
            let first = pool.insert(peer(1), 1, 10, 100, 0).unwrap();
            let second = pool.insert(peer(2), 2, 10, 100, 0).unwrap();
            assert!(pool.get(&first, 0).is_some());
            let third = pool.insert(peer(3), 3, 10, 100, 0).unwrap();
            assert!(pool.get(&first, 0).is_some());
            assert!(pool.get(&second, 0).is_none());
            assert!(pool.get(&third, 0).is_some());
        }
    }

    #[test]
    fn a_value_above_the_budget_evicts_nothing() {
        let mut pool = SessionPool::new(4, 25);
        let kept = pool.insert(peer(1), 1, 20, 100, 0).unwrap();
        assert!(pool.insert(peer(2), 2, 26, 100, 0).is_none());
        assert!(pool.get(&kept, 0).is_some());
    }

    #[test]
    fn insert_removes_expired_sessions_first() {
        let mut pool = SessionPool::new(2, 1000);
        let live = pool.insert(peer(1), 1, 10, 100, 0).unwrap();
        pool.insert(peer(2), 2, 10, 5, 0).unwrap();
        pool.insert(peer(3), 3, 10, 100, 6).unwrap();
        assert!(pool.get(&live, 6).is_some());
    }
}
