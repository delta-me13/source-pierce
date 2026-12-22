//! Compio 后端需要的少量同步原语。
//!
//! Compio 0.19 没有自带 `Notify`（futures-util 也没有），而流控等待、
//! 关闭广播都需要它。这里提供一个最小实现：语义接近
//! `tokio::sync::Notify::notify_waiters`——每次 `notify_waiters` 递增
//! generation 并唤醒当前所有等待者。
//!
//! generation 机制避免了「persist permit」方案的丢唤醒问题：错过一次
//! 唤醒的等待者在下次 poll 时看到 generation 已变化会立即返回 Ready，
//! 从而重新检查条件；多个等待者也能各自收到唤醒（广播语义）。
//!
//! 等待者注册时登记唯一 id，`Notified` 被 drop 时从等待表移除，因此
//! `select!` 每轮重建 future 不会让 waker 无限累积。

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

/// 广播等待/唤醒原语。
#[derive(Debug, Default)]
pub struct Notify {
    inner: Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    generation: u64,
    next_id: u64,
    waiters: HashMap<u64, Waker>,
}

impl Notify {
    /// 新建空的 [`Notify`]。
    pub fn new() -> Self {
        Self::default()
    }

    /// 唤醒所有当前等待者，并递增 generation。
    pub fn notify_waiters(&self) {
        let mut inner = self.inner.lock().expect("notify 锁");
        inner.generation = inner.generation.wrapping_add(1);
        let wakers: Vec<Waker> = inner.waiters.drain().map(|(_, waker)| waker).collect();
        drop(inner);
        for waker in wakers {
            waker.wake();
        }
    }

    /// 返回一个等待下一次唤醒的 future。
    pub fn notified(&self) -> Notified<'_> {
        let mut inner = self.inner.lock().expect("notify 锁");
        let observed = inner.generation;
        let id = inner.next_id;
        inner.next_id = inner.next_id.wrapping_add(1);
        drop(inner);
        Notified {
            notify: self,
            observed,
            id,
            registered: false,
        }
    }
}

/// [`Notify::notified`] 返回的 future；每次创建只观察创建之后的唤醒。
pub struct Notified<'a> {
    notify: &'a Notify,
    observed: u64,
    id: u64,
    registered: bool,
}

impl Future for Notified<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let mut inner = this.notify.inner.lock().expect("notify 锁");
        if inner.generation != this.observed {
            if this.registered {
                inner.waiters.remove(&this.id);
                this.registered = false;
            }
            return Poll::Ready(());
        }
        inner.waiters.insert(this.id, cx.waker().clone());
        this.registered = true;
        Poll::Pending
    }
}

impl Drop for Notified<'_> {
    fn drop(&mut self) {
        if self.registered
            && let Ok(mut inner) = self.notify.inner.lock()
        {
            inner.waiters.remove(&self.id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Wake;

    struct CountingWake(AtomicUsize);

    impl Wake for CountingWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn poll_once(future: Pin<&mut Notified<'_>>, waker: &Waker) -> Poll<()> {
        let mut cx = Context::from_waker(waker);
        future.poll(&mut cx)
    }

    #[test]
    fn notified_before_wakeup_becomes_ready_and_wakes_all_waiters() {
        let notify = Notify::new();
        let counter = Arc::new(CountingWake(AtomicUsize::new(0)));
        let waker = Waker::from(counter.clone());
        let mut first = Box::pin(notify.notified());
        let mut second = Box::pin(notify.notified());
        assert!(poll_once(first.as_mut(), &waker).is_pending());
        assert!(poll_once(second.as_mut(), &waker).is_pending());
        assert_eq!(notify.inner.lock().unwrap().waiters.len(), 2);

        notify.notify_waiters();

        assert_eq!(counter.0.load(Ordering::SeqCst), 2, "广播应唤醒全部等待者");
        assert!(notify.inner.lock().unwrap().waiters.is_empty());
        assert_eq!(poll_once(first.as_mut(), &waker), Poll::Ready(()));
        assert_eq!(poll_once(second.as_mut(), &waker), Poll::Ready(()));
    }

    #[test]
    fn future_created_after_notify_waits_for_next_notify() {
        let notify = Notify::new();
        let counter = Arc::new(CountingWake(AtomicUsize::new(0)));
        let waker = Waker::from(counter.clone());
        notify.notify_waiters();
        let mut late = Box::pin(notify.notified());
        assert!(
            poll_once(late.as_mut(), &waker).is_pending(),
            "只观察创建之后的唤醒，不持久化 permit"
        );
        notify.notify_waiters();
        assert_eq!(counter.0.load(Ordering::SeqCst), 1);
        assert_eq!(poll_once(late.as_mut(), &waker), Poll::Ready(()));
    }

    #[test]
    fn dropping_waiter_unregisters_it_without_affecting_others() {
        let notify = Notify::new();
        let counter = Arc::new(CountingWake(AtomicUsize::new(0)));
        let waker = Waker::from(counter.clone());
        let mut kept = Box::pin(notify.notified());
        {
            let mut dropped = Box::pin(notify.notified());
            assert!(poll_once(dropped.as_mut(), &waker).is_pending());
            assert!(poll_once(kept.as_mut(), &waker).is_pending());
            assert_eq!(notify.inner.lock().unwrap().waiters.len(), 2);
        }
        assert_eq!(
            notify.inner.lock().unwrap().waiters.len(),
            1,
            "被 drop 的等待者必须从等待表注销"
        );
        notify.notify_waiters();
        assert_eq!(counter.0.load(Ordering::SeqCst), 1);
        assert_eq!(poll_once(kept.as_mut(), &waker), Poll::Ready(()));
        assert!(notify.inner.lock().unwrap().waiters.is_empty());
    }
}
