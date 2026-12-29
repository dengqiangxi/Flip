use std::fs;
#[cfg(unix)]
use std::path::Path;

use serde::{Deserialize, Serialize};

#[cfg(unix)]
use crate::error::{FlipError, FlipResult};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SerialPortInfo {
    pub path: String,
    pub name: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SerialConnectRequest {
    pub port_path: String,
    #[serde(default = "default_baud")]
    pub baud_rate: u32,
    #[serde(default = "default_data_bits")]
    pub data_bits: u8,
    /// `"none"` | `"odd"` | `"even"`
    #[serde(default = "default_parity")]
    pub parity: String,
    #[serde(default = "default_stop_bits")]
    pub stop_bits: u8,
    #[serde(default = "default_cols")]
    pub cols: u16,
    #[serde(default = "default_rows")]
    pub rows: u16,
    #[serde(default)]
    pub private_mode: bool,
}

fn default_baud() -> u32 {
    115_200
}
fn default_data_bits() -> u8 {
    8
}
fn default_parity() -> String {
    "none".into()
}
fn default_stop_bits() -> u8 {
    1
}
fn default_cols() -> u16 {
    120
}
fn default_rows() -> u16 {
    34
}

pub fn list_serial_ports(include_bluetooth: bool) -> Vec<SerialPortInfo> {
    let mut ports = Vec::new();
    let Ok(entries) = fs::read_dir("/dev") else {
        return ports;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("cu.") && !name.starts_with("ttyUSB") && !name.starts_with("ttyACM") {
            continue;
        }
        let lower = name.to_lowercase();
        let is_bt = lower.contains("bluetooth") || lower.contains("wlan-debug");
        if is_bt && !include_bluetooth {
            continue;
        }
        let kind = if lower.contains("usbserial")
            || lower.contains("usbmodem")
            || lower.contains("ttyusb")
            || lower.contains("ttyacm")
        {
            "usb"
        } else if is_bt {
            "bluetooth"
        } else {
            "serial"
        };
        ports.push(SerialPortInfo {
            path: format!("/dev/{name}"),
            name,
            kind: kind.into(),
        });
    }
    ports.sort_by(|a, b| a.name.cmp(&b.name));
    ports
}

#[cfg(unix)]
fn baud_to_speed(baud: u32) -> FlipResult<libc::speed_t> {
    let s = match baud {
        1200 => libc::B1200,
        2400 => libc::B2400,
        4800 => libc::B4800,
        9600 => libc::B9600,
        19200 => libc::B19200,
        38400 => libc::B38400,
        57600 => libc::B57600,
        115200 => libc::B115200,
        230400 => libc::B230400,
        #[cfg(target_os = "macos")]
        460800 => 460800,
        #[cfg(target_os = "macos")]
        921600 => 921600,
        other => {
            return Err(FlipError::InvalidArgument(format!(
                "unsupported serial baud rate: {other}"
            )));
        }
    };
    Ok(s)
}

/// Open and configure a POSIX serial port (`/dev/cu.*` or PTY loopback in tests) in raw mode.
/// Returns two duplicated `std::fs::File` handles (reader, writer) referencing the configured fd.
#[cfg(unix)]
pub fn open_serial_port(req: &SerialConnectRequest) -> FlipResult<(std::fs::File, std::fs::File)> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd;

    let path = req.port_path.trim();
    if path.is_empty() || !Path::new(path).exists() {
        return Err(FlipError::NotFound(format!(
            "serial port does not exist: {path}"
        )));
    }
    if !path.starts_with("/dev/") {
        return Err(FlipError::InvalidArgument(
            "serial port path must be under /dev/".into(),
        ));
    }

    let speed = baud_to_speed(req.baud_rate)?;
    let c_path = CString::new(path)
        .map_err(|_| FlipError::InvalidArgument("invalid serial port path".into()))?;

    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(FlipError::Pty(format!(
            "failed to open serial port {path}: {err}"
        )));
    }

    // Clear O_NONBLOCK for clean blocking reads in dedicated background thread
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK);
        }
    }

    unsafe {
        let mut tio: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(fd, &mut tio) == 0 {
            libc::cfmakeraw(&mut tio);
            tio.c_cflag |= libc::CREAD | libc::CLOCAL;
            tio.c_cflag &= !libc::CSIZE;
            tio.c_cflag |= match req.data_bits {
                5 => libc::CS5,
                6 => libc::CS6,
                7 => libc::CS7,
                _ => libc::CS8,
            };
            match req.parity.to_lowercase().as_str() {
                "odd" => {
                    tio.c_cflag |= libc::PARENB | libc::PARODD;
                }
                "even" => {
                    tio.c_cflag |= libc::PARENB;
                    tio.c_cflag &= !libc::PARODD;
                }
                _ => {
                    tio.c_cflag &= !libc::PARENB;
                }
            }
            if req.stop_bits == 2 {
                tio.c_cflag |= libc::CSTOPB;
            } else {
                tio.c_cflag &= !libc::CSTOPB;
            }
            let _ = libc::cfsetspeed(&mut tio, speed);
            tio.c_cc[libc::VMIN] = 1;
            tio.c_cc[libc::VTIME] = 0;
            let _ = libc::tcsetattr(fd, libc::TCSANOW, &tio);
        }
    }

    let writer_fd = unsafe { libc::dup(fd) };
    if writer_fd < 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(FlipError::Pty(format!("failed to dup serial fd: {err}")));
    }

    let reader = unsafe { std::fs::File::from_raw_fd(fd) };
    let writer = unsafe { std::fs::File::from_raw_fd(writer_fd) };
    Ok((reader, writer))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn serial_port_rejects_non_dev_paths_and_bad_baud() {
        let bad_path = SerialConnectRequest {
            port_path: "/tmp/not-a-serial-port".into(),
            baud_rate: 115200,
            data_bits: 8,
            parity: "none".into(),
            stop_bits: 1,
            cols: 80,
            rows: 24,
            private_mode: false,
        };
        assert!(open_serial_port(&bad_path).is_err());
        assert!(baud_to_speed(12345).is_err());
        assert!(baud_to_speed(115200).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn serial_open_works_against_posix_pty_pair_under_dev() {
        use std::ffi::CStr;
        use std::os::fd::FromRawFd;

        let mut master_fd: libc::c_int = -1;
        let mut slave_fd: libc::c_int = -1;
        let mut name_buf = [0 as libc::c_char; 256];
        let rc = unsafe {
            libc::openpty(
                &mut master_fd,
                &mut slave_fd,
                name_buf.as_mut_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 0, "openpty failed");
        let slave_path = unsafe { CStr::from_ptr(name_buf.as_ptr()) }
            .to_string_lossy()
            .to_string();
        let mut master = unsafe { std::fs::File::from_raw_fd(master_fd) };
        let _slave_keepalive = unsafe { std::fs::File::from_raw_fd(slave_fd) };

        let req = SerialConnectRequest {
            port_path: slave_path,
            baud_rate: 115200,
            data_bits: 8,
            parity: "none".into(),
            stop_bits: 1,
            cols: 80,
            rows: 24,
            private_mode: false,
        };
        let (mut ser_reader, mut ser_writer) = open_serial_port(&req).unwrap();

        ser_writer.write_all(b"AT+PING\r\n").unwrap();
        ser_writer.flush().unwrap();
        let mut got = [0u8; 9];
        master.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"AT+PING\r\n");

        master.write_all(b"OK\r\n").unwrap();
        master.flush().unwrap();
        let mut reply = [0u8; 4];
        ser_reader.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"OK\r\n");
    }
}
