use proc_macro::TokenStream;

/// Expands to `fn greeting() -> &'static str`.
#[proc_macro]
pub fn make_greeting(_input: TokenStream) -> TokenStream {
    "fn greeting() -> &'static str { \"from a proc macro\" }".parse().unwrap()
}
