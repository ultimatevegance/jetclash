//! An isolated VLESS peer. Only the synthetic outbound in the disposable
//! profile trusts this identity. No certificate is added to a system store.
use super::HOST;
use anyhow::{Result, ensure};
use std::{io::Read, net::TcpStream, sync::Arc};
use tokio_rustls::rustls::{
    ServerConfig, ServerConnection, StreamOwned, crypto::aws_lc_rs, pki_types::PrivatePkcs8KeyDer,
};
use uuid::Uuid;

type Connection = StreamOwned<ServerConnection, TcpStream>;

pub(super) struct Fixture {
    id: Uuid,
    fingerprint: String,
    tls: Arc<ServerConfig>,
}

impl Fixture {
    pub(super) fn new() -> Result<Self> {
        let identity = rcgen::generate_simple_self_signed(vec![HOST.to_string()])?;
        let cert = identity.cert.der();
        let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
        let tls = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key.into())?;
        Ok(Self {
            id: Uuid::new_v4(),
            fingerprint: jetclash_updates::digest(cert.as_ref()),
            tls: Arc::new(tls),
        })
    }

    pub(super) fn node(&self, port: u16) -> String {
        format!(
            "type: vless, server: {HOST}, port: {port}, uuid: '{}', udp: true, network: tcp, tls: true, fingerprint: '{}'",
            self.id, self.fingerprint
        )
    }

    pub(super) fn receive(
        &self,
        socket: TcpStream,
        port: u16,
        expected: &[u8],
    ) -> Result<(Connection, [u8; 12])> {
        let mut stream = StreamOwned::new(ServerConnection::new(self.tls.clone())?, socket);
        let mut header = [0; 19];
        stream.read_exact(&mut header)?;
        assert_eq!(header[0], 0);
        ensure!(
            &header[1..17] == self.id.as_bytes(),
            "unexpected VLESS UUID"
        );
        assert_eq!(&header[17..], &[0, 3]); // no addons, Mux

        // XUDP NEW frame, with an optional eight-byte global ID.
        let mut size = [0; 2];
        stream.read_exact(&mut size)?;
        let len = usize::from(u16::from_be_bytes(size));
        ensure!(matches!(len, 12 | 20), "unexpected XUDP header size {len}");
        let mut frame = [0; 12];
        stream.read_exact(&mut frame)?;
        if len == 20 {
            stream.read_exact(&mut [0; 8])?;
        }
        assert_eq!(&frame[2..5], &[1, 1, 2]); // NEW, DATA, UDP
        assert_eq!(&frame[5..7], &port.to_be_bytes());
        assert_eq!(frame[7], 1);
        assert_eq!(&frame[8..12], &HOST.octets());
        stream.read_exact(&mut size)?;
        assert_eq!(usize::from(u16::from_be_bytes(size)), expected.len());
        let mut payload = vec![0; expected.len()];
        stream.read_exact(&mut payload)?;
        assert_eq!(payload, expected);
        Ok((stream, frame))
    }
}
