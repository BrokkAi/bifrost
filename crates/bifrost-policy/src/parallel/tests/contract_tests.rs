use super::*;

#[test]
fn bounded_parallel_mapping_preserves_input_positions() {
    let items = [11usize, 29, 37, 43, 59];
    let serial = map_bounded(1, &items, |item| item * item);
    let parallel = map_bounded(3, &items, |item| item * item);
    assert_eq!(parallel, serial);
    assert_eq!(parallel, items.map(|item| item * item));
}

#[brokk_bifrost_test_macros::hardwon(
    "#15242: a policy panic in map_bounded kept claiming new policies until the queue drained, holding a hosted check ~260 s (#15241)"
)]
#[test]
fn a_panicking_item_stops_the_other_workers_from_claiming_new_items() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    // Set by a thread-local destructor of the panicking worker's thread. Those
    // destructors run when the thread exits, after the unwind has left the
    // worker loop (and so after its queue guard dropped), so observing the flag
    // proves the queue was already stopped. No timing assumption.
    static PANICKING_WORKER_EXITED: AtomicBool = AtomicBool::new(false);
    struct MarkExitOnDrop;
    impl Drop for MarkExitOnDrop {
        fn drop(&mut self) {
            PANICKING_WORKER_EXITED.store(true, Ordering::SeqCst);
        }
    }
    thread_local! {
        static EXIT_MARKER: std::cell::RefCell<Option<MarkExitOnDrop>> =
            const { std::cell::RefCell::new(None) };
    }

    let items: Vec<usize> = (0..64).collect();
    let ran = AtomicUsize::new(0);
    let outcome = std::panic::catch_unwind(|| {
        map_bounded(2, &items, |item| {
            if item == 0 {
                EXIT_MARKER.with(|marker| *marker.borrow_mut() = Some(MarkExitOnDrop));
                panic!("policy boom");
            }
            ran.fetch_add(1, Ordering::SeqCst);
            if item == 1 {
                // Item 1 is the sibling's in-flight item: hold it until the
                // panicking worker's thread has exited, so any claim after this
                // point is a claim after the queue guard ran.
                while !PANICKING_WORKER_EXITED.load(Ordering::SeqCst) {
                    std::thread::yield_now();
                }
            }
            item
        })
    });
    let payload = outcome.expect_err("the worker panic must resume in the caller");
    let message = payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str));
    assert_eq!(message, Some("policy boom"));
    // Only the sibling's in-flight item may finish; without the queue guard the
    // sibling drains all 63 remaining items.
    assert!(
        ran.load(Ordering::SeqCst) <= 1,
        "{} items ran after a panic with 2 workers",
        ran.load(Ordering::SeqCst)
    );
}
