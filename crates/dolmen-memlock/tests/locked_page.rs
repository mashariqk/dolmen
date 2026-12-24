// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::error::Error;

use dolmen_memlock::LockedKeyPage;

#[test]
fn stores_only_the_requested_secret_length() -> Result<(), Box<dyn Error>> {
    let secret = [0x5a_u8; 32];
    let page = LockedKeyPage::new(&secret)?;
    assert_eq!(page.as_slice(), secret);
    assert_eq!(page.as_slice().as_ptr() as usize % 4096, 0);
    Ok(())
}
