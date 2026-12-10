// Guarded-paths cuts the normal continuation after a call only when every
// possible target is proven never to return. Each `*_case` function is read
// for its `before`, `stop` and `after` calls.
use std::sync::Mutex;
mod calm;
mod reexports;
mod stops;
use stops::halt as halt_alias;
use calm::halt as calm_alias;

fn before() {}
fn after() {}
fn hit() {}
fn stop() -> ! { loop {} }

// Cut: a workspace `-> !` function, in this file, in another file, through an
// import alias, and through a re-export alias declared in another file.
fn local_case() { before(); stop(); after(); }
fn cross_file_case() { before(); stops::halt(); after(); }
fn alias_case() { before(); halt_alias(); after(); }
fn method_case(d: stops::Doomed) { before(); d.die(); after(); }
fn reexport_case() { before(); reexports::renamed_halt(); after(); }

// Not cut: a same-name function that returns, directly and through an alias,
// and a name two glob imports both supply.
fn returning_case() { before(); calm::halt(); after(); }
fn returning_alias_case() { before(); calm_alias(); after(); }
mod ambiguous {
    use super::calm::*;
    use super::stops::*;
    pub fn ambiguous_case() { super::before(); halt(); super::after(); }
}

// The call stays reachable; only the sibling continuation is cut.
fn branch_case(flag: bool) { if flag { before(); } else { stop(); } hit(); }
fn dead_loop_case() { before(); stop(); loop { after(); } }
fn held_case(m: &Mutex<Vec<i32>>) { let g = m.lock().unwrap(); hit(); stop(); g.len(); }
// A cut changes the seed's topology, so its incoming return is refined.
fn seed_case(flag: bool) { if flag { return; } else { stop(); } }
fn caller_case() { seed_case(true); }

// Not cut: a trait method has an open target set, an `async fn` builds a
// future, and a function pointer or closure has no declaration to read.
trait Stopper { fn halt(&self) -> !; }
fn trait_object_case(x: &dyn Stopper) { before(); x.halt(); after(); }
fn generic_case<T: Stopper>(x: T) { before(); x.halt(); after(); }
async fn async_stop() -> ! { loop {} }
fn async_case() { before(); async_stop(); after(); }
fn pointer_case(ptr: fn() -> !) { before(); ptr(); after(); }
fn closure_case() { let c = || -> ! { loop {} }; before(); c(); after(); }
// Not cut: only a bare `!` return type counts, not an alias of it or a
// reference to it.
type Never = !;
fn never_alias() -> Never { loop {} }
fn never_alias_case() { before(); never_alias(); after(); }
fn wrapped() -> &'static ! { loop {} }
fn wrapped_case() { before(); wrapped(); after(); }
fn unresolved_case() { before(); missing(); after(); }

// Not cut until BrokkAi/bifrost-packs#464 publishes exact authored summaries
// for these standard-library functions; a path spelling is not a proof.
fn exit_case() { before(); std::process::exit(1); after(); }
fn abort_case() { before(); std::process::abort(); after(); }
