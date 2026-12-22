// SPDX-License-Identifier: Apache-2.0
//! Nitrokey's OpenPGP and PIV applets on one virtual card: it connects to
//! `vpcd` and appears as a reader in `pcscd`. A `SELECT` by application id
//! picks the applet, as on the real key. The serial is wired as the firmware
//! wires it: the first four bytes of the device id, for both applets.
//!
//! State lives in RAM. The user presence check of the virtual platform answers
//! itself, so a touch policy can be set and read but proves nothing about a
//! person. Test only.

mod dispatch;

use iso7816::command::CommandView;
use iso7816::{Command, Instruction, Status};
use trussed::pipe::TrussedChannel;
use trussed::virt::{self, Client, Runner, StoreConfig};

use crate::dispatch::{BACKENDS, Dispatch};

/// Nitrokey's OpenPGP manufacturer id, as its firmware sets it.
const MANUFACTURER: [u8; 2] = [0x00, 0x0F];
/// Longest command or response, chained or not.
const BUFFER: usize = 7609;
/// The registered id that opens the PIV application id (NIST).
const PIV_RID: [u8; 5] = [0xA0, 0x00, 0x00, 0x03, 0x08];
/// The registered id that opens the OpenPGP application id.
const OPENPGP_RID: [u8; 5] = [0xD2, 0x76, 0x00, 0x01, 0x24];

type Trussed = Client<'static, Dispatch>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Applet {
    OpenPgp,
    Piv,
}

struct VirtualCard {
    openpgp: opcard::Card<Trussed>,
    piv: piv_authenticator::Authenticator<Trussed>,
    selected: Option<Applet>,
    /// A chained command received so far.
    chain: Option<Command<BUFFER>>,
    /// The last response and how much of it has been sent.
    response: heapless::Vec<u8, BUFFER>,
    sent: usize,
}

impl VirtualCard {
    fn deselect(&mut self) {
        match self.selected.take() {
            Some(Applet::OpenPgp) => self.openpgp.reset(),
            Some(Applet::Piv) => self.piv.deselect(),
            None => {}
        }
    }

    /// Run one complete command on the applet it is for.
    fn run(&mut self, command: CommandView<'_>) -> Result<(), Status> {
        if command.instruction() == Instruction::Select && command.p1 == 0x04 {
            let data: &[u8] = command.data();
            let applet = if data.starts_with(&OPENPGP_RID) {
                Applet::OpenPgp
            } else if data.starts_with(&PIV_RID) {
                Applet::Piv
            } else {
                return Err(Status::NotFound);
            };
            if self.selected != Some(applet) {
                self.deselect();
                self.selected = Some(applet);
            }
        }
        match self.selected {
            Some(Applet::OpenPgp) => self.openpgp.handle(command, &mut self.response),
            Some(Applet::Piv) => self.piv.respond(command, &mut self.response),
            None => Err(Status::NotFound),
        }
    }

    /// Join command chains, run the command and hand out the response in the
    /// pieces the host asks for.
    fn exchange(&mut self, request: &[u8]) -> Result<(&[u8], Status), Status> {
        let part = Command::<BUFFER>::try_from(request).map_err(|_| Status::WrongLength)?;
        let last = part.class().chain().last_or_only();
        let command = match self.chain.take() {
            Some(mut whole) => {
                whole
                    .extend_from_command(&part)
                    .map_err(|_| Status::WrongLength)?;
                whole
            }
            None => part,
        };
        if !last {
            self.chain = Some(command);
            return Ok((&[], Status::Success));
        }
        if command.instruction() != Instruction::GetResponse {
            self.response.clear();
            self.sent = 0;
            self.run(command.as_view())?;
        }
        let n = command.expected().min(self.response.len() - self.sent);
        let data = &self.response[self.sent..self.sent + n];
        self.sent += n;
        let rest = self.response.len() - self.sent;
        let status = match u8::try_from(rest) {
            Ok(0) => Status::Success,
            Ok(rest) => Status::MoreAvailable(rest),
            Err(_) => Status::MoreAvailable(u8::MAX),
        };
        Ok((data, status))
    }
}

impl vpicc::VSmartCard for VirtualCard {
    fn power_on(&mut self) {}

    fn power_off(&mut self) {
        self.reset();
    }

    fn reset(&mut self) {
        self.deselect();
        self.chain = None;
    }

    fn execute(&mut self, request: &[u8]) -> Vec<u8> {
        let (data, status) = self.exchange(request).unwrap_or_else(|s| (&[], s));
        let status: [u8; 2] = status.into();
        [data, &status].concat()
    }
}

fn main() -> Result<(), String> {
    // Eight hex digits: the serial both applets report.
    let serial = std::env::args().nth(1).unwrap_or_else(|| "c0ffee01".into());
    let serial = u32::from_str_radix(&serial, 16).map_err(|e| format!("serial {serial}: {e}"))?;
    let mut uuid = [0u8; 16];
    uuid[..4].copy_from_slice(&serial.to_be_bytes());

    virt::with_platform(StoreConfig::ram(), |platform| {
        static OPENPGP: TrussedChannel = TrussedChannel::new();
        static PIV: TrussedChannel = TrussedChannel::new();
        let mut runner = Runner::new();
        let mut client = |channel: &'static TrussedChannel, id: &str| {
            let (requester, responder) = channel.split().ok_or("channel taken")?;
            runner.add_endpoint(responder, id, BACKENDS);
            Ok::<Trussed, &str>(Client::new(requester, runner.syscall(), None))
        };
        let openpgp = client(&OPENPGP, "opcard")?;
        let piv = client(&PIV, "piv")?;

        runner.run(platform, Dispatch::new(), || {
            let mut options = opcard::Options::default();
            options.manufacturer = MANUFACTURER;
            options.serial = serial.to_be_bytes();
            options.button_available = true;
            let mut card = VirtualCard {
                openpgp: opcard::Card::new(openpgp, options),
                piv: piv_authenticator::Authenticator::new(
                    piv,
                    piv_authenticator::Options::default().uuid(Some(uuid)),
                ),
                selected: None,
                chain: None,
                response: heapless::Vec::new(),
                sent: 0,
            };
            vpicc::connect()
                .map_err(|e| format!("cannot reach vpcd: {e}"))?
                .run(&mut card)
                .map_err(|e| format!("virtual card stopped: {e}"))
        })
    })
}
