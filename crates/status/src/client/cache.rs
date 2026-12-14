use std::{
    collections::HashMap,
    hash::Hash,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use parking_lot::RwLock;

use crate::{EncodedStatusMap, StatusMap};

use super::{MaybeCached, ProviderError, StatusMapProvider, TypedStatusMapProvider};

/// Limits of a [`Cached`] status map provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheLimits {
    /// Maximum number of status lists kept at once.
    ///
    /// When the cache is full, storing another list first drops the expired
    /// entries and then, if it is still full, the entry closest to expiry
    /// (the oldest one among equals). Zero disables caching.
    pub max_entries: usize,

    /// Time to live of a list that states none, used when `maximum_ttl` is
    /// `None`.
    pub default_ttl: Duration,

    /// Upper bound on the time to live of every list, including the time to
    /// live a list states itself.
    pub maximum_ttl: Option<Duration>,
}

impl CacheLimits {
    /// Default [`max_entries`](Self::max_entries).
    pub const DEFAULT_MAX_ENTRIES: usize = 1024;

    /// Default [`default_ttl`](Self::default_ttl): 5 minutes.
    pub const DEFAULT_TTL: Duration = Duration::from_secs(5 * 60);
}

impl Default for CacheLimits {
    /// 1024 entries, a 5 minute default time to live, no maximum time to live.
    fn default() -> Self {
        Self {
            max_entries: Self::DEFAULT_MAX_ENTRIES,
            default_ttl: Self::DEFAULT_TTL,
            maximum_ttl: None,
        }
    }
}

/// Source of the current time used by [`Cached`].
///
/// Time to live is measured on the monotonic clock; a list's own expiry is an
/// absolute wall-clock time and is compared with the system clock.
trait Clock: Send + Sync {
    fn instant(&self) -> Instant;

    fn system_time(&self) -> SystemTime;
}

/// The real clocks: [`Instant::now`] and [`SystemTime::now`].
struct SystemClock;

impl Clock for SystemClock {
    fn instant(&self) -> Instant {
        Instant::now()
    }

    fn system_time(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// Status map provider caching the decoded status lists of another provider.
///
/// A list is served from the cache until the earliest of:
/// - its retrieval time plus its time to live: the smallest of
///   [`StatusMap::time_to_live`] and [`CacheLimits::maximum_ttl`], or
///   [`CacheLimits::default_ttl`] when neither is given. This is measured on
///   the monotonic clock;
/// - [`StatusMap::expires_at`] (`exp` of a token status list, `validUntil`
///   of a bitstring status list credential). This is checked against the
///   system clock on every lookup, so a list is not served past its stated
///   expiry even if the system clock jumps forward.
///
/// A list that is already past its `expires_at` when it is retrieved is
/// returned but not cached. Errors are never cached. The cache holds at most
/// [`CacheLimits::max_entries`] lists.
///
/// Concurrent misses on the same key each call the underlying provider, and
/// each caller receives the list its own call returned. Of those lists, the
/// cache keeps the one whose call started last, whatever the order in which
/// the calls complete: a slow response fetched earlier never replaces a list
/// fetched later.
pub struct Cached<I: ?Sized + ToOwned, T: EncodedStatusMap, R> {
    remote_provider: R,
    map: RwLock<HashMap<I::Owned, CacheEntry<T::Decoded>>>,
    limits: CacheLimits,
    clock: Arc<dyn Clock>,
}

impl<I: ?Sized + ToOwned, T: EncodedStatusMap, R> Cached<I, T, R> {
    /// Creates a cache in front of `remote_provider`, with the default
    /// [`CacheLimits`] and the given maximum time to live.
    pub fn new(remote_provider: R, maximum_ttl: Option<Duration>) -> Self {
        Self::with_limits(
            remote_provider,
            CacheLimits {
                maximum_ttl,
                ..CacheLimits::default()
            },
        )
    }

    /// Creates a cache in front of `remote_provider` with the given limits.
    pub fn with_limits(remote_provider: R, limits: CacheLimits) -> Self {
        Self {
            remote_provider,
            map: RwLock::new(HashMap::new()),
            limits,
            clock: Arc::new(SystemClock),
        }
    }

    /// Replaces the clock of this cache.
    #[cfg(test)]
    fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Limits of this cache.
    pub fn limits(&self) -> &CacheLimits {
        &self.limits
    }

    /// Current time on both clocks.
    fn now(&self) -> Now {
        Now {
            instant: self.clock.instant(),
            system: self.clock.system_time(),
        }
    }

    /// Builds the cache entry for `status_map`, whose retrieval started at
    /// `fetch_started` and completed at `now`, or returns `None` if the list
    /// must not be cached.
    fn new_entry(
        &self,
        status_map: &Arc<T::Decoded>,
        fetch_started: Instant,
        now: Now,
    ) -> Option<CacheEntry<T::Decoded>> {
        if self.limits.max_entries == 0 {
            return None;
        }

        let ttl = match (status_map.time_to_live(), self.limits.maximum_ttl) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => self.limits.default_ttl,
        };

        // `None` stands for a deadline too far to represent as an `Instant`.
        let mut expires = now.instant.checked_add(ttl);

        let expires_at = status_map.expires_at();
        if let Some(expires_at) = expires_at {
            let remaining = expires_at
                .duration_since(now.system)
                .ok()
                .filter(|d| !d.is_zero())?;
            if let Some(list_expires) = now.instant.checked_add(remaining) {
                expires = Some(expires.map_or(list_expires, |e| e.min(list_expires)));
            }
        }

        Some(CacheEntry {
            status_map: status_map.clone(),
            fetch_started,
            retrieved: now.instant,
            expires,
            expires_at,
        })
    }
}

impl<I: ?Sized + ToOwned + Eq + Hash, T: EncodedStatusMap, R: TypedStatusMapProvider<I, T>>
    Cached<I, T, R>
where
    I::Owned: Eq + Hash,
{
    async fn get_status_map(&self, id: &I) -> Result<Arc<T::Decoded>, ProviderError> {
        {
            let now = self.now();
            let map = self.map.read();
            if let Some(entry) = map.get(id) {
                if !entry.is_expired(now) {
                    return Ok(entry.status_map.clone());
                }
            }
        }

        let fetch_started = self.clock.instant();

        // No lock is held across this call. The provider's future is boxed so
        // that wrapping a deep one (such as `HttpClient`'s) does not push the
        // layout of this future past the default recursion limit.
        let status_map = Arc::new(
            Box::pin(self.remote_provider.get_typed(id))
                .await?
                .into_owned(),
        );

        let now = self.now();
        if let Some(entry) = self.new_entry(&status_map, fetch_started, now) {
            let mut map = self.map.write();
            match map.get(id) {
                // A concurrent call that started later already stored its
                // list: it is at least as recent as this one.
                Some(existing) if existing.fetch_started > fetch_started => (),
                Some(_) => {
                    map.insert(id.to_owned(), entry);
                }
                None => {
                    if map.len() >= self.limits.max_entries {
                        make_room(&mut map, self.limits.max_entries, now);
                    }
                    map.insert(id.to_owned(), entry);
                }
            }
        }

        Ok(status_map)
    }
}

/// Removes entries until `map` holds fewer than `max_entries`: the expired
/// ones first, then the ones closest to expiry.
fn make_room<K: Eq + Hash, T>(map: &mut HashMap<K, CacheEntry<T>>, max_entries: usize, now: Now) {
    map.retain(|_, entry| !entry.is_expired(now));

    while map.len() >= max_entries {
        let Some(victim) = map.values().map(CacheEntry::eviction_rank).min() else {
            break;
        };

        // Removes exactly one entry with the lowest rank. This does not need
        // `K: Clone`, which a `min_by_key` and `remove` would.
        let mut removed = false;
        map.retain(|_, entry| {
            if !removed && entry.eviction_rank() == victim {
                removed = true;
                false
            } else {
                true
            }
        });
    }
}

impl<I: ?Sized + ToOwned + Eq + Hash, T: EncodedStatusMap, R: TypedStatusMapProvider<I, T>>
    StatusMapProvider<I> for Cached<I, T, R>
where
    I::Owned: Eq + Hash,
{
}

impl<I: ?Sized + ToOwned + Eq + Hash, T: EncodedStatusMap, R: TypedStatusMapProvider<I, T>>
    TypedStatusMapProvider<I, T> for Cached<I, T, R>
where
    I::Owned: Eq + Hash,
{
    async fn get_typed(&self, id: &I) -> Result<MaybeCached<T::Decoded>, ProviderError> {
        Ok(MaybeCached::Cached(self.get_status_map(id).await?))
    }
}

/// A reading of both clocks.
#[derive(Clone, Copy)]
struct Now {
    instant: Instant,
    system: SystemTime,
}

struct CacheEntry<T> {
    status_map: Arc<T>,
    /// Instant at which the call to the provider that returned this list
    /// started.
    fetch_started: Instant,
    /// Instant at which that call completed.
    retrieved: Instant,
    /// Instant from which the entry is no longer served; `None` if it is
    /// too far to represent.
    expires: Option<Instant>,
    /// The list's own expiry, from which the entry is no longer served
    /// whatever the monotonic clock says.
    expires_at: Option<SystemTime>,
}

impl<T> CacheEntry<T> {
    fn is_expired(&self, now: Now) -> bool {
        self.expires.is_some_and(|expires| now.instant >= expires)
            || self.expires_at.is_some_and(|at| now.system >= at)
    }

    /// Entries with the lowest rank are evicted first: closest to expiry,
    /// then oldest.
    fn eviction_rank(&self) -> (bool, Option<Instant>, Instant) {
        (self.expires.is_none(), self.expires, self.retrieved)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{HashMap, VecDeque},
        future::Future,
        pin::{pin, Pin},
        sync::{Arc, Mutex},
        task::{Context, Poll, Waker},
        time::{Duration, Instant, SystemTime},
    };

    use crate::{EncodedStatusMap, StatusMap, StatusSizeError};

    use super::{CacheLimits, Cached, Clock};
    use crate::client::{MaybeCached, ProviderError, StatusMapProvider, TypedStatusMapProvider};

    /// Clock that only moves when the test moves it. The wall clock can also
    /// jump on its own, as after a correction of the system time.
    struct FakeClock {
        instant: Mutex<Instant>,
        system: Mutex<SystemTime>,
    }

    impl FakeClock {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                instant: Mutex::new(Instant::now()),
                system: Mutex::new(SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)),
            })
        }

        /// Lets `d` pass on both clocks.
        fn advance(&self, d: Duration) {
            *self.instant.lock().unwrap() += d;
            *self.system.lock().unwrap() += d;
        }

        /// Moves the wall clock forward by `d`; the monotonic clock stays.
        fn jump_wall_clock_forward(&self, d: Duration) {
            *self.system.lock().unwrap() += d;
        }

        /// Moves the wall clock back by `d`; the monotonic clock stays.
        fn jump_wall_clock_back(&self, d: Duration) {
            *self.system.lock().unwrap() -= d;
        }
    }

    impl Clock for FakeClock {
        fn instant(&self) -> Instant {
            *self.instant.lock().unwrap()
        }

        fn system_time(&self) -> SystemTime {
            *self.system.lock().unwrap()
        }
    }

    /// Decoded list whose time to live and expiry the test chooses. `tag`
    /// tells lists of the same key apart.
    #[derive(Clone)]
    struct FakeMap {
        ttl: Option<Duration>,
        expires_at: Option<SystemTime>,
        tag: u32,
    }

    impl StatusMap for FakeMap {
        type Key = usize;
        type StatusSize = u8;
        type Status = u8;

        fn time_to_live(&self) -> Option<Duration> {
            self.ttl
        }

        fn expires_at(&self) -> Option<SystemTime> {
            self.expires_at
        }

        fn get_by_key(&self, _: Option<u8>, _: usize) -> Result<Option<u8>, StatusSizeError> {
            Ok(Some(0))
        }
    }

    struct FakeEncoded;

    impl EncodedStatusMap for FakeEncoded {
        type Decoded = FakeMap;
        type DecodeError = std::convert::Infallible;

        fn decode(self) -> Result<FakeMap, Self::DecodeError> {
            unreachable!()
        }
    }

    /// Provider serving `FakeMap`s keyed by `str`, counting calls per key.
    #[derive(Default)]
    struct CountingProvider {
        lists: HashMap<String, FakeMap>,
        calls: Mutex<HashMap<String, usize>>,
    }

    impl CountingProvider {
        fn with(mut self, id: &str, ttl: Option<Duration>, expires_at: Option<SystemTime>) -> Self {
            self.lists.insert(
                id.to_owned(),
                FakeMap {
                    ttl,
                    expires_at,
                    tag: 0,
                },
            );
            self
        }

        fn calls(&self, id: &str) -> usize {
            self.calls.lock().unwrap().get(id).copied().unwrap_or(0)
        }
    }

    impl TypedStatusMapProvider<str, FakeEncoded> for CountingProvider {
        async fn get_typed(&self, id: &str) -> Result<MaybeCached<FakeMap>, ProviderError> {
            *self.calls.lock().unwrap().entry(id.to_owned()).or_default() += 1;
            self.lists
                .get(id)
                .cloned()
                .map(MaybeCached::NotCached)
                .ok_or(ProviderError::NotFound)
        }
    }

    type TestCache = Cached<str, FakeEncoded, CountingProvider>;

    /// Puts `cache` on a fake clock.
    fn on_fake_clock(cache: TestCache) -> (TestCache, Arc<FakeClock>) {
        let clock = FakeClock::new();
        (cache.with_clock(clock.clone()), clock)
    }

    async fn get(cache: &TestCache, id: &str) {
        cache.get::<FakeEncoded>(id).await.unwrap();
    }

    fn calls(cache: &TestCache, id: &str) -> usize {
        cache.remote_provider.calls(id)
    }

    const SHORT: Duration = Duration::from_secs(10);
    const LONG: Duration = Duration::from_secs(60);
    const TICK: Duration = Duration::from_millis(1);

    fn limits(
        max_entries: usize,
        default_ttl: Duration,
        maximum_ttl: Option<Duration>,
    ) -> CacheLimits {
        CacheLimits {
            max_entries,
            default_ttl,
            maximum_ttl,
        }
    }

    #[test]
    fn default_limits() {
        let limits = CacheLimits::default();
        assert_eq!(limits.max_entries, 1024);
        assert_eq!(limits.default_ttl, Duration::from_secs(300));
        assert_eq!(limits.maximum_ttl, None);

        let cache = TestCache::new(CountingProvider::default(), Some(LONG));
        assert_eq!(cache.limits().max_entries, 1024);
        assert_eq!(cache.limits().default_ttl, Duration::from_secs(300));
        assert_eq!(cache.limits().maximum_ttl, Some(LONG));
    }

    #[tokio::test]
    async fn fresh_entry_is_served_from_cache() {
        let provider = CountingProvider::default().with("a", Some(LONG), None);
        let (cache, clock) = on_fake_clock(TestCache::new(provider, None));
        get(&cache, "a").await;
        get(&cache, "a").await;
        clock.advance(LONG - TICK);
        get(&cache, "a").await;
        assert_eq!(calls(&cache, "a"), 1);
    }

    #[tokio::test]
    async fn errors_are_not_cached() {
        let cache = TestCache::new(CountingProvider::default(), None);
        assert!(cache.get::<FakeEncoded>("missing").await.is_err());
        assert!(cache.get::<FakeEncoded>("missing").await.is_err());
        assert_eq!(calls(&cache, "missing"), 2);
    }

    #[tokio::test]
    async fn default_ttl_applies_when_list_and_caller_give_none() {
        let provider = CountingProvider::default().with("a", None, None);
        let (cache, clock) =
            on_fake_clock(TestCache::with_limits(provider, limits(8, SHORT, None)));
        get(&cache, "a").await;
        clock.advance(SHORT - TICK);
        get(&cache, "a").await;
        assert_eq!(calls(&cache, "a"), 1);
        clock.advance(TICK);
        get(&cache, "a").await;
        assert_eq!(calls(&cache, "a"), 2);
    }

    #[tokio::test]
    async fn list_ttl_wins_over_larger_default() {
        let provider = CountingProvider::default().with("a", Some(SHORT), None);
        let (cache, clock) = on_fake_clock(TestCache::with_limits(provider, limits(8, LONG, None)));
        get(&cache, "a").await;
        clock.advance(SHORT);
        get(&cache, "a").await;
        assert_eq!(calls(&cache, "a"), 2);
    }

    #[tokio::test]
    async fn list_ttl_wins_when_smaller_than_maximum() {
        let provider = CountingProvider::default().with("a", Some(SHORT), None);
        let (cache, clock) = on_fake_clock(TestCache::with_limits(
            provider,
            limits(8, LONG, Some(LONG)),
        ));
        get(&cache, "a").await;
        clock.advance(SHORT);
        get(&cache, "a").await;
        assert_eq!(calls(&cache, "a"), 2);
    }

    #[tokio::test]
    async fn maximum_ttl_wins_when_smaller_than_list_ttl() {
        let provider = CountingProvider::default().with("a", Some(LONG), None);
        let (cache, clock) = on_fake_clock(TestCache::new(provider, Some(SHORT)));
        get(&cache, "a").await;
        clock.advance(SHORT);
        get(&cache, "a").await;
        assert_eq!(calls(&cache, "a"), 2);
    }

    #[tokio::test]
    async fn maximum_ttl_wins_over_larger_default() {
        let provider = CountingProvider::default().with("a", None, None);
        let (cache, clock) = on_fake_clock(TestCache::with_limits(
            provider,
            limits(8, LONG, Some(SHORT)),
        ));
        get(&cache, "a").await;
        clock.advance(SHORT);
        get(&cache, "a").await;
        assert_eq!(calls(&cache, "a"), 2);
    }

    #[tokio::test]
    async fn entry_expires_at_list_expiry() {
        let clock = FakeClock::new();
        let expires_at = clock.system_time() + SHORT;
        let provider = CountingProvider::default().with("a", Some(LONG), Some(expires_at));
        let cache = TestCache::new(provider, Some(LONG)).with_clock(clock.clone());
        get(&cache, "a").await;
        clock.advance(SHORT - TICK);
        get(&cache, "a").await;
        assert_eq!(calls(&cache, "a"), 1);
        clock.advance(TICK);
        get(&cache, "a").await;
        assert_eq!(calls(&cache, "a"), 2);
    }

    #[tokio::test]
    async fn already_expired_list_is_not_cached() {
        let clock = FakeClock::new();
        let expires_at = clock.system_time() - Duration::from_secs(1);
        let provider = CountingProvider::default().with("a", Some(LONG), Some(expires_at));
        let cache = TestCache::new(provider, None).with_clock(clock);
        get(&cache, "a").await;
        get(&cache, "a").await;
        assert_eq!(calls(&cache, "a"), 2);
        assert!(cache.map.read().is_empty());
    }

    /// The wall clock moves forward past the list's `expires_at` while the
    /// monotonic deadline is still ahead: the list is no longer served.
    #[tokio::test]
    async fn wall_clock_jump_past_list_expiry_stops_serving_it() {
        let clock = FakeClock::new();
        let expires_at = clock.system_time() + Duration::from_secs(30);
        let provider = CountingProvider::default().with("a", Some(LONG), Some(expires_at));
        let cache = TestCache::new(provider, None).with_clock(clock.clone());
        get(&cache, "a").await;

        clock.jump_wall_clock_forward(Duration::from_secs(30) - TICK);
        get(&cache, "a").await;
        assert_eq!(calls(&cache, "a"), 1);

        clock.jump_wall_clock_forward(TICK);
        get(&cache, "a").await;
        assert_eq!(calls(&cache, "a"), 2);
    }

    /// The wall clock moves back: the monotonic deadline still ends the
    /// entry at the list's expiry as measured when it was retrieved.
    #[tokio::test]
    async fn wall_clock_jump_back_does_not_extend_list_expiry() {
        let clock = FakeClock::new();
        let expires_at = clock.system_time() + Duration::from_secs(30);
        let provider = CountingProvider::default().with("a", Some(LONG), Some(expires_at));
        let cache = TestCache::new(provider, None).with_clock(clock.clone());
        get(&cache, "a").await;

        clock.jump_wall_clock_back(Duration::from_secs(3600));
        clock.advance(Duration::from_secs(30));
        get(&cache, "a").await;
        assert_eq!(calls(&cache, "a"), 2);
    }

    #[tokio::test]
    async fn full_cache_evicts_oldest_and_refetches_it() {
        let provider = CountingProvider::default()
            .with("a", None, None)
            .with("b", None, None)
            .with("c", None, None);
        let (cache, clock) = on_fake_clock(TestCache::with_limits(provider, limits(2, LONG, None)));
        get(&cache, "a").await;
        clock.advance(TICK);
        get(&cache, "b").await;
        clock.advance(TICK);
        get(&cache, "c").await;
        assert_eq!(cache.map.read().len(), 2);

        get(&cache, "a").await;
        assert_eq!(calls(&cache, "a"), 2);
        get(&cache, "c").await;
        assert_eq!(calls(&cache, "c"), 1);
        assert_eq!(cache.map.read().len(), 2);
    }

    #[tokio::test]
    async fn full_cache_evicts_entry_closest_to_expiry() {
        let provider = CountingProvider::default()
            .with("long", Some(LONG), None)
            .with("short", Some(Duration::from_secs(30)), None)
            .with("new", Some(LONG), None);
        let (cache, clock) = on_fake_clock(TestCache::with_limits(provider, limits(2, LONG, None)));
        get(&cache, "long").await;
        clock.advance(TICK);
        get(&cache, "short").await;
        clock.advance(TICK);
        get(&cache, "new").await;

        get(&cache, "long").await;
        assert_eq!(calls(&cache, "long"), 1);
        get(&cache, "short").await;
        assert_eq!(calls(&cache, "short"), 2);
    }

    #[tokio::test]
    async fn full_cache_drops_expired_entries_first() {
        let provider = CountingProvider::default()
            .with("expiring", Some(SHORT), None)
            .with("a", Some(LONG), None)
            .with("b", Some(LONG), None)
            .with("c", Some(LONG), None);
        let (cache, clock) = on_fake_clock(TestCache::with_limits(provider, limits(3, LONG, None)));
        get(&cache, "a").await;
        get(&cache, "expiring").await;
        get(&cache, "b").await;
        clock.advance(SHORT);
        get(&cache, "c").await;

        get(&cache, "a").await;
        get(&cache, "b").await;
        assert_eq!(calls(&cache, "a"), 1);
        assert_eq!(calls(&cache, "b"), 1);
    }

    /// An entry past its `expires_at` on the wall clock counts as expired
    /// when making room, even though its monotonic deadline is the latest.
    #[tokio::test]
    async fn full_cache_drops_entries_past_wall_clock_expiry_first() {
        let clock = FakeClock::new();
        let expires_at = clock.system_time() + Duration::from_secs(100);
        let provider = CountingProvider::default()
            .with("listed", Some(LONG * 10), Some(expires_at))
            .with("b", Some(Duration::from_secs(50)), None)
            .with("c", Some(LONG), None);
        let cache =
            TestCache::with_limits(provider, limits(2, LONG, None)).with_clock(clock.clone());
        get(&cache, "listed").await;
        get(&cache, "b").await;

        clock.jump_wall_clock_forward(Duration::from_secs(100));
        get(&cache, "c").await;

        get(&cache, "b").await;
        assert_eq!(calls(&cache, "b"), 1);
    }

    #[tokio::test]
    async fn zero_max_entries_disables_caching() {
        let provider = CountingProvider::default().with("a", Some(LONG), None);
        let cache = TestCache::with_limits(provider, limits(0, LONG, None));
        get(&cache, "a").await;
        get(&cache, "a").await;
        assert_eq!(calls(&cache, "a"), 2);
    }

    /// One-shot slot the test fills to complete a pending provider call.
    type Gate = Arc<Mutex<Option<FakeMap>>>;

    /// Provider whose calls complete only when the test opens their gate,
    /// in any order. Each call advances the clock, so calls that start one
    /// after the other have distinct start instants.
    struct GatedProvider {
        clock: Arc<FakeClock>,
        gates: Mutex<VecDeque<Gate>>,
        calls: Mutex<usize>,
    }

    impl TypedStatusMapProvider<str, FakeEncoded> for GatedProvider {
        async fn get_typed(&self, _: &str) -> Result<MaybeCached<FakeMap>, ProviderError> {
            *self.calls.lock().unwrap() += 1;
            self.clock.advance(TICK);
            let gate = self.gates.lock().unwrap().pop_front().unwrap();
            std::future::poll_fn(|_| match gate.lock().unwrap().take() {
                Some(map) => Poll::Ready(Ok(MaybeCached::NotCached(map))),
                None => Poll::Pending,
            })
            .await
        }
    }

    type GatedCache = Cached<str, FakeEncoded, GatedProvider>;

    fn gated_cache() -> (GatedCache, Gate, Gate) {
        let clock = FakeClock::new();
        let first = Gate::default();
        let second = Gate::default();
        let provider = GatedProvider {
            clock: clock.clone(),
            gates: Mutex::new(VecDeque::from([first.clone(), second.clone()])),
            calls: Mutex::new(0),
        };
        let cache = GatedCache::new(provider, None).with_clock(clock);
        (cache, first, second)
    }

    fn open(gate: &Gate, tag: u32) {
        *gate.lock().unwrap() = Some(FakeMap {
            ttl: Some(LONG),
            expires_at: None,
            tag,
        });
    }

    fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
        future.poll(&mut Context::from_waker(Waker::noop()))
    }

    /// Two concurrent misses on one key; the call that started first
    /// completes last. Each caller gets its own list, and the cache keeps
    /// the list of the call that started last.
    #[tokio::test]
    async fn late_response_of_earlier_miss_does_not_replace_newer_list() {
        let (cache, first, second) = gated_cache();

        let mut earlier = pin!(cache.get::<FakeEncoded>("a"));
        assert!(poll_once(earlier.as_mut()).is_pending());
        let mut later = pin!(cache.get::<FakeEncoded>("a"));
        assert!(poll_once(later.as_mut()).is_pending());

        open(&second, 2);
        assert_eq!(later.await.unwrap().tag, 2);
        open(&first, 1);
        assert_eq!(earlier.await.unwrap().tag, 1);

        assert_eq!(cache.get::<FakeEncoded>("a").await.unwrap().tag, 2);
        assert_eq!(*cache.remote_provider.calls.lock().unwrap(), 2);
    }

    /// Control for the test above: when the calls complete in the order
    /// they started, the later list replaces the earlier one.
    #[tokio::test]
    async fn in_order_responses_keep_the_later_list() {
        let (cache, first, second) = gated_cache();

        let mut earlier = pin!(cache.get::<FakeEncoded>("a"));
        assert!(poll_once(earlier.as_mut()).is_pending());
        let mut later = pin!(cache.get::<FakeEncoded>("a"));
        assert!(poll_once(later.as_mut()).is_pending());

        open(&first, 1);
        assert_eq!(earlier.await.unwrap().tag, 1);
        open(&second, 2);
        assert_eq!(later.await.unwrap().tag, 2);

        assert_eq!(cache.get::<FakeEncoded>("a").await.unwrap().tag, 2);
        assert_eq!(*cache.remote_provider.calls.lock().unwrap(), 2);
    }

    /// `Cached` wraps `HttpClient` directly, keyed by the unsized `Uri`.
    #[tokio::test]
    async fn wraps_http_client() {
        use crate::{bitstring_status_list::BitstringStatusListCredential, FromBytesOptions};
        use iref::{Uri, UriBuf};
        use ssi_claims_core::VerificationParameters;
        use ssi_dids::{VerificationMethodDIDResolver, DIDJWK};
        use std::{
            io::{Read, Write},
            net::TcpListener,
            sync::{
                atomic::{AtomicUsize, Ordering},
                Arc,
            },
        };

        const BODY: &str = r#"{
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential", "BitstringStatusListCredential"],
            "credentialSubject": {
                "type": "BitstringStatusList",
                "statusPurpose": "revocation",
                "encodedList": "uH4sIAAAAAAAAA-3BMQEAAADCoPVPbQwfoAAAAAAAAAAAAAAAAAAAAIC3AYbSVKsAQAAA"
            }
        }"#;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let server_hits = hits.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut request = Vec::new();
                let mut buf = [0u8; 1024];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    request.extend_from_slice(&buf[..n]);
                }
                server_hits.fetch_add(1, Ordering::SeqCst);
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/vc+ld+json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{BODY}",
                    BODY.len()
                );
                stream.write_all(response.as_bytes()).unwrap();
            }
        });

        let verifier =
            VerificationParameters::from_resolver(VerificationMethodDIDResolver::new(DIDJWK));
        let client =
            crate::client::HttpClient::new_with(verifier, FromBytesOptions::ALLOW_UNSECURED);
        let cache: Cached<Uri, BitstringStatusListCredential, _> = Cached::new(client, None);

        let url = UriBuf::new(format!("http://127.0.0.1:{port}/list").into_bytes()).unwrap();
        let list = cache
            .get::<BitstringStatusListCredential>(&url)
            .await
            .unwrap();
        assert!(matches!(list, MaybeCached::Cached(_)));
        cache
            .get::<BitstringStatusListCredential>(&url)
            .await
            .unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }
}
