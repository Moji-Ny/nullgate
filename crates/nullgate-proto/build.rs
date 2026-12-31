fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=../../proto/nullgate/v1/inspection.proto");
    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(
            &["../../proto/nullgate/v1/inspection.proto"],
            &["../../proto"],
        )?;
    Ok(())
}
