//! Privileged client process for the system-wide Violet VPN packet device.
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    net::Ipv4Addr,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use wireguard_violet::{config::{Config, Endpoint}, engine::{Engine, PacketPort}};

const DEFAULT_CONFIG: &str = "/data/wireguard.conf";
const DEVICE: &str = "/dev/violet/vpn";

#[cfg(feature = "ui")]
#[path = "wireguard/ui.rs"]
mod ui;

struct Device(File);

impl Device {
    fn open() -> io::Result<Self> {
        Ok(Self(OpenOptions::new().read(true).write(true)
            .custom_flags(libc::O_NONBLOCK).open(DEVICE)?))
    }

    fn write_record(&mut self, record: &[u8], deadline: Instant, cancelled: &AtomicBool) -> io::Result<()> {
        loop {
            check_cancelled(cancelled)?;
            match self.0.write(record) {
                Ok(n) if n == record.len() => return Ok(()),
                Ok(_) => return Err(io::Error::new(io::ErrorKind::WriteZero, "short VPN device configuration write")),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn resolve(&mut self, name: &str, cancelled: &AtomicBool) -> io::Result<Ipv4Addr> {
        let mut query = b"VPNR".to_vec();
        query.extend_from_slice(name.as_bytes());
        let deadline = Instant::now() + Duration::from_secs(10);
        if let Err(error) = self.write_record(&query, deadline, cancelled) {
            if error.raw_os_error() == Some(libc::ENETDOWN) {
                return Err(io::Error::other("Peer hostname needs a fresh lookup. Use an IPv4 endpoint, or Disconnect then Connect."));
            }
            return Err(error);
        }
        let mut bytes = [0u8; 4];
        loop {
            check_cancelled(cancelled)?;
            match self.0.read(&mut bytes) {
                Ok(4) => return Ok(bytes.into()),
                Ok(_) => return Err(io::Error::other("Invalid native peer lookup response")),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    return Err(io::Error::other("Peer hostname lookup timed out"));
                }
                Err(error) => return Err(error),
            }
        }
    }
}

fn check_cancelled(cancelled: &AtomicBool) -> io::Result<()> {
    if cancelled.load(Ordering::Acquire) { Err(io::Error::other("VPN setup cancelled")) } else { Ok(()) }
}

impl PacketPort for Device {
    fn receive(&mut self, bytes: &mut [u8]) -> io::Result<usize> { self.0.read(bytes) }
    fn send(&mut self, bytes: &[u8]) -> io::Result<usize> { self.0.write(bytes) }
}

fn load_profile(path: &Path) -> io::Result<Config> {
    // The runtime authorizes this application's private data paths. The
    // caller supplying --config is responsible for equivalent protection.
    let config = Config::read(File::open(path)?)?;
    config.policy().validate_profile()?;
    Ok(config)
}

fn prepare_engine(mut config: Config, mut port: Device, cancelled: &AtomicBool) -> io::Result<Engine<Device>> {
    if let Endpoint::Name { name, .. } = &config.policy().endpoint {
        let address = port.resolve(name, cancelled)?;
        config.resolve_endpoint(address)?;
    }
    config.policy().validate_device()?;
    let header = config.policy().device_header()?;
    port.write_record(&header, Instant::now() + Duration::from_secs(5), cancelled)?;
    let engine = Engine::new(config, port)?;
    println!("wireguard: route locked; awaiting authenticated peer");
    Ok(engine)
}

fn start_engine(path: &Path) -> io::Result<Engine<Device>> {
    let config = load_profile(path)?;
    prepare_engine(config, Device::open()?, &AtomicBool::new(false))
}

fn run() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let mut path = PathBuf::from(DEFAULT_CONFIG);
    let mut daemon = false;
    let mut custom = false;
    while let Some(arg) = args.next() {
        if arg == "--daemon" && !daemon {
            daemon = true;
        } else if arg == "--config" && !custom {
            path = args.next().map(PathBuf::from).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "--config requires an owner-protected file"))?;
            custom = true;
        } else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "usage: wireguard [--daemon [--config path]]"));
        }
    }
    if daemon { return start_engine(&path)?.run(); }
    if custom { return Err(io::Error::new(io::ErrorKind::InvalidInput, "--config is for explicit daemon mode")); }
    #[cfg(feature = "ui")]
    return ui::run();
    #[cfg(not(feature = "ui"))]
    Err(io::Error::new(io::ErrorKind::Unsupported, "this build requires explicit --daemon"))
}

fn main() {
    if let Err(error) = run() {
        // Error values contain no key material. Device close preserves the
        // route lock until the owner issues a separate privileged stop.
        eprintln!("wireguard: {error}");
        std::process::exit(1);
    }
}
