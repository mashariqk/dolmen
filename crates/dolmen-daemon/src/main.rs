// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
#![forbid(unsafe_code)]

#[tokio::main]
async fn main() {
    if let Err(error) = dolmen_daemon::run().await {
        eprintln!("dolmend: {error}");
        std::process::exit(1);
    }
}
