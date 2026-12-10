fn f(a: bool, b: bool, c: bool, d: bool, stop: bool, other: bool) {
    let flag = a && b;
    let ready = c && d;
    if stop { return; }
    if other { return; }
    if flag {
        if !flag { impossible(); }
        true_route();
    } else {
        false_route();
    }
    hit();
}

fn g(a: bool, b: bool) -> i32 {
    let ready = a || probe(b);
    if ready { audit(); }
    return 1;
}

fn twelve(c0: bool, c1: bool, c2: bool, c3: bool, c4: bool, c5: bool, c6: bool, c7: bool, c8: bool, c9: bool, c10: bool, c11: bool) {
    if c0 { a0(); } else { b0(); }
    if c1 { a1(); } else { b1(); }
    if c2 { a2(); } else { b2(); }
    if c3 { a3(); } else { b3(); }
    if c4 { a4(); } else { b4(); }
    if c5 { a5(); } else { b5(); }
    if c6 { a6(); } else { b6(); }
    if c7 { a7(); } else { b7(); }
    if c8 { a8(); } else { b8(); }
    if c9 { a9(); } else { b9(); }
    if c10 { a10(); } else { b10(); }
    if c11 { a11(); } else { b11(); }
    hit();
}

fn shared() {
    let c: bool = cond();
    if c { a1(); } else { a2(); }
    if c { t1(); } else { t2(); }
    hit();
}

fn locked(c: bool, m: &Mutex<i32>) {
    let g = m.lock().unwrap();
    if c { drop(g); } else { work(); }
    hit();
}

fn early(c: bool, r: Result<(), ()>) -> Result<(), ()> {
    if c { r?; } else { other(); }
    hit();
    Ok(())
}

fn held_ten(c0: bool, c1: bool, c2: bool, c3: bool, c4: bool, c5: bool, c6: bool, c7: bool, c8: bool, c9: bool, m0: &std::sync::Mutex<i32>, m1: &std::sync::Mutex<i32>, m2: &std::sync::Mutex<i32>, m3: &std::sync::Mutex<i32>, m4: &std::sync::Mutex<i32>, m5: &std::sync::Mutex<i32>, m6: &std::sync::Mutex<i32>, m7: &std::sync::Mutex<i32>, m8: &std::sync::Mutex<i32>, m9: &std::sync::Mutex<i32>) {
    let g0 = m0.lock().unwrap();
    if c0 { drop(g0); } else { work0(); }
    let g1 = m1.lock().unwrap();
    if c1 { drop(g1); } else { work1(); }
    let g2 = m2.lock().unwrap();
    if c2 { drop(g2); } else { work2(); }
    let g3 = m3.lock().unwrap();
    if c3 { drop(g3); } else { work3(); }
    let g4 = m4.lock().unwrap();
    if c4 { drop(g4); } else { work4(); }
    let g5 = m5.lock().unwrap();
    if c5 { drop(g5); } else { work5(); }
    let g6 = m6.lock().unwrap();
    if c6 { drop(g6); } else { work6(); }
    let g7 = m7.lock().unwrap();
    if c7 { drop(g7); } else { work7(); }
    let g8 = m8.lock().unwrap();
    if c8 { drop(g8); } else { work8(); }
    let g9 = m9.lock().unwrap();
    if c9 { drop(g9); } else { work9(); }
    hit();
}

fn held_mixed(c: bool, m: &std::sync::Mutex<i32>) {
    let g = m.lock().unwrap();
    if c { stash(g); } else { work(); }
    hit();
}

fn held_disjoint(c: bool, m: &std::sync::Mutex<i32>, n: &std::sync::Mutex<i32>) {
    let g1 = m.lock().unwrap();
    let g2 = n.lock().unwrap();
    if c { drop(g1); } else { drop(g2); }
    hit();
}

fn value_guarded(t: &[i32], k: usize) {
    let v = if has(t, k) { t[k] } else { 0 };
    if v != 0 { if v == 1 { hit(); } }
}

fn value_ignored(t: &[i32], k: usize) {
    let v = if has(t, k) { t[k] } else { 0 };
    hit();
}
