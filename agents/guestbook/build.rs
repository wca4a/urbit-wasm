fn main() -> std::io::Result<()> {
    ship_sdk_build::Api::new().serve("api/guestbook.proto").compile()?;
    // The guestbook's own web page, served by the ship at the guestbook's address.
    ship_sdk_build::Page::new("page").compile()
}
