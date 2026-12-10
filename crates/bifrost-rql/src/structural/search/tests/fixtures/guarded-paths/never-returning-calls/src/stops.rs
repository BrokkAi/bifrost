pub fn halt() -> ! { loop {} }
pub struct Doomed;
impl Doomed {
    pub fn die(&self) -> ! { loop {} }
}
