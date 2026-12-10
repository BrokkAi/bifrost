//! #17330 test programs and policies for in-crate tests. The golden family
//! `tests/fixtures/golden/taint-kill-selector-gaps/` carries the same cases;
//! these copies exist because the open-core projection forbids public crate
//! sources from reading private test fixtures.

pub(crate) const KILL_GAP_APP: &str = r##"def regional_source():
    return 1

def regional_sink(value):
    pass

def clean(wanted):
    return wanted

def run():
    clean(3)
    regional_sink(regional_source())

def uncertain(target):
    target(11, 22)
"##;

pub(crate) const KILL_GAP_POLICY: &str = r##"(policy :schema-version 1 :id "test.kill-gaps" :name "Kill gap probe" :message "synthetic flow" :severity warning
 :analysis (analysis :type taint :mode may :call-modeling (call-modeling :unmodeled optimistic)
 :sources (endpoint-set :entries [(source :id input :display-name "input" :categories [input.user]
  :selector (rql :schema-version 1 (language python (call :callee (name "regional_source"))))
  :bind return-value :labels [untrusted])])
 :sanitizers (endpoint-set :entries [(sanitizer :id clean :selector (rql :schema-version 1 (call-argument :formal-name "wanted" (call-bindings (call-shape (language python (call)))))) :input (argument :index 0) :output return-value :removes [untrusted])])
 :sinks (endpoint-set :entries [(sink :id output :display-name "output" :categories [data.sensitive]
  :selector (rql :schema-version 1 (call-argument :formal-index 0 (call-bindings (call-shape (language python (call :callee (name "regional_sink")))))))
  :dangerous-operand (argument :index 0) :accepts [untrusted])])))
"##;

pub(crate) const CONDITIONAL_GAP_APP: &str = r##"def regional_source():
    return 1

def regional_sink(value):
    pass

def check(value):
    return value > 0

def run():
    v = regional_source()
    regional_sink(v)

def uncertain(target):
    target(11)
"##;

pub(crate) const CONDITIONAL_GAP_POLICY: &str = r##"(policy :schema-version 1 :id "test.kill-gaps" :name "Kill gap probe" :message "synthetic flow" :severity warning
 :analysis (analysis :type taint :mode may :call-modeling (call-modeling :unmodeled optimistic)
 :sources (endpoint-set :entries [(source :id input :display-name "input" :categories [input.user]
  :selector (rql :schema-version 1 (language python (call :callee (name "regional_source"))))
  :bind return-value :labels [untrusted])])
 :sanitizers (endpoint-set :entries [(sanitizer :id guard :selector (rql :schema-version 1 (call-argument :formal-name "value" (call-bindings (call-shape (language python (call)))))) :when (result true) :sanitizes (argument :index 0) :removes [untrusted])])
 :sinks (endpoint-set :entries [(sink :id output :display-name "output" :categories [data.sensitive]
  :selector (rql :schema-version 1 (call-argument :formal-index 0 (call-bindings (call-shape (language python (call :callee (name "regional_sink")))))))
  :dangerous-operand (argument :index 0) :accepts [untrusted])])))
"##;

pub(crate) const CONDITIONAL_UNPROVEN_APP: &str = r##"def regional_source():
    return 1

def regional_sink(value):
    pass

def check(value):
    return value > 0

def run():
    v = regional_source()
    if check(v):
        regional_sink(v)
"##;

pub(crate) const CONDITIONAL_UNPROVEN_POLICY: &str = r##"(policy :schema-version 1 :id "test.kill-gaps" :name "Kill gap probe" :message "synthetic flow" :severity warning
 :analysis (analysis :type taint :mode may :call-modeling (call-modeling :unmodeled optimistic)
 :sources (endpoint-set :entries [(source :id input :display-name "input" :categories [input.user]
  :selector (rql :schema-version 1 (language python (call :callee (name "regional_source"))))
  :bind return-value :labels [untrusted])])
 :sanitizers (endpoint-set :entries [(sanitizer :id guard :selector (rql :schema-version 1 (call-argument :formal-name "value" (call-bindings (call-shape (language python (call)))))) :when (result true) :sanitizes (argument :index 0) :removes [untrusted])])
 :sinks (endpoint-set :entries [(sink :id output :display-name "output" :categories [data.sensitive]
  :selector (rql :schema-version 1 (call-argument :formal-index 0 (call-bindings (call-shape (language python (call :callee (name "regional_sink")))))))
  :dangerous-operand (argument :index 0) :accepts [untrusted])])))
"##;

pub(crate) const CONDITIONAL_PROVEN_FALSE_LIB: &str = r##"fn regional_source() -> &'static str { "input" }
fn regional_sink(_: &str) {}
fn check(_: &str, _: bool) -> bool { true }
pub fn run() { let v: &str = regional_source(); if check(v, false) { regional_sink(v); } }
"##;

pub(crate) const CONDITIONAL_PROVEN_FALSE_POLICY: &str = r##"(policy :schema-version 1 :id "test.kill-gaps" :name "Kill gap probe" :message "synthetic flow" :severity warning
 :analysis (analysis :type taint :mode may :call-modeling (call-modeling :unmodeled optimistic)
 :sources (endpoint-set :entries [(source :id input :display-name "input" :categories [input.user] :selector (rql :schema-version 1 (language rust (call :callee (name "regional_source")))) :bind return-value :labels [untrusted])])
 :sanitizers (endpoint-set :entries [(sanitizer :id guard :selector (rql :schema-version 1 (language rust (call-argument :formal-index 0 (call-bindings (call-shape (call :callee (name "check"))))))) :when (result true) :sanitizes (argument :index 0) :requires [(argument :index 1 :equals true)] :removes [untrusted])])
 :sinks (endpoint-set :entries [(sink :id output :display-name "output" :categories [data.sensitive] :selector (rql :schema-version 1 (language rust (call :callee (name "regional_sink")))) :dangerous-operand (argument :index 0) :accepts [untrusted])])))
"##;
