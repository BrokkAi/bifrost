use std::sync::Mutex;
fn before() {}
fn after() {}
fn hit() {}
fn panic_case() { before(); panic!(); after(); }
fn unreachable_case() { before(); unreachable!(); after(); }
fn todo_case() { before(); todo!(); after(); }
fn unimplemented_case() { before(); unimplemented!(); after(); }
fn assertion_case() { before(); assert!(false); after(); }
fn qualified_assertion_case() { before(); core::assert!(false, "failure"); after(); }
fn debug_assertion_case() { before(); debug_assert!(false); after(); }
fn conditional_assertion_case(c: bool) { before(); assert!(c); after(); }
fn branch_case(flag: bool) { if flag { before(); } else { panic!(); } hit(); }
fn dead_loop() { before(); panic!(); loop { after(); } }
fn held_case(m: &Mutex<Vec<i32>>) { let g = m.lock().unwrap(); hit(); panic!(); g.len(); }
fn released_case(m: &Mutex<Vec<i32>>) { let g = m.lock().unwrap(); drop(g); hit(); panic!(); }
fn seed(flag: bool) { if flag { return; } else { panic!(); } }
fn caller() { seed(true); }
mod shadow {
    macro_rules! panic { () => {} }
    fn shadowed() { super::before(); panic!(); super::after(); }
}
mod shadow_assert {
    macro_rules! assert { ($condition:expr) => {} }
    fn shadowed_assert() { super::before(); assert!(false); super::after(); }
}
async fn async_never() -> ! { loop {} }
trait Stop { fn stop(&self) -> !; }
fn function_controls(x: &dyn Stop, ptr: fn() -> !) {
    x.stop(); after();
    ptr(); after();
    async_never(); after();
    std::process::exit(1); after();
    std::process::abort(); after();
}
fn constant_sibling() { if false { return; } hit(); }
