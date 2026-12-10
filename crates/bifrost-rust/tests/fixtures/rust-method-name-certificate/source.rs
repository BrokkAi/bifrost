fn probe(x: Unknown) {
    x.m();
    (x).m();
    x.m::<T>();
    x.r#try();
    (x.m)();
    T::m();
    <T as Tr>::m();
    f();
    f::<T>();
    r#try();
    rewrite!(x.m());
    println!("{}", x.m());
    x.m(@);
}
