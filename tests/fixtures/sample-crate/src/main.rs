include!(concat!(env!("OUT_DIR"), "/generated.rs"));

extern "C" {
    fn answer() -> i32;
}

sample_macros::make_greeting!();

fn main() {
    println!("{} {} {}", GENERATED, unsafe { answer() }, greeting());
}
