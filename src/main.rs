use clap::Parser;
use hearsay::cli::{run, Cli};

#[async_std::main]
async fn main() {
    let cli = Cli::parse();
    let json = cli.json;
    if let Err(error) = run(cli).await {
        if json {
            println!("{}", error.json());
        } else {
            eprintln!("{error}");
        }
        std::process::exit(error.exit_code());
    }
}
