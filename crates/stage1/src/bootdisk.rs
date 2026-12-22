// SPDX-License-Identifier: MIT OR Apache-2.0

//! The boot disk's GPT digests and NVMe identity, for the attestation.
//!
//! The firmware measures the boot disk's GPT (`EV_EFI_GPT_EVENT`, PCR5; PCR2 on GCE TDX), and
//! stage2 rewrites that GPT, so a verifier needs the digests to replay the PCR. They are read
//! from the disk here rather than from the firmware event log, which not every platform hands
//! to Linux intact. The firmware also names the disk's boot option after its NVMe identity
//! and measures that variable into PCR1 (on EC2 it carries the EBS volume ID), so the
//! identity of the same disk goes with the digests.
//!
//! Which disk that is comes from lockboot-bootdisk, which stage2 partitions by too.

use anyhow::Result;
use vaportpm_attest::gpt::uefi_gpt_data_device;
use vaportpm_attest::{BootDisk, GptDigests, NvmeIdentity};

/// GPT digests and NVMe identity of the boot disk.
pub fn boot_disk() -> Result<BootDisk> {
    let dev = lockboot_bootdisk::find()?;
    let data = uefi_gpt_data_device(&dev)?;
    let nvme = NvmeIdentity::read_device(&dev)?;
    eprintln!(
        "stage1: boot disk {} ({} bytes of UEFI_GPT_DATA){}",
        dev.display(),
        data.len(),
        match &nvme {
            Some(n) => format!(", NVMe {} {} nsid {}", n.model, n.serial, n.nsid),
            None => String::new(),
        }
    );
    Ok(BootDisk {
        gpt: GptDigests::of(&data),
        nvme,
    })
}
