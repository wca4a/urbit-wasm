fn main() -> std::io::Result<()> {
    ship_sdk_build::Api::new().serve("api/probe.proto").compile()?;
    // The probe's page, which tries one way out of the page at a time and tells the agent.
    ship_sdk_build::Page::new("page").compile()
}
