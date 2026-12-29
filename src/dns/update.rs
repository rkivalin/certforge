use std::fmt::Debug;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::time::{Duration, SystemTime};

use hickory_proto::op::update_message::append;
use hickory_proto::op::{
    DEFAULT_MAX_PAYLOAD_LEN, DnsRequest, DnsRequestOptions, DnsResponse, Edns, Message, OpCode,
    Query, ResponseCode, UpdateMessage,
};
use hickory_proto::rr::rdata::tlsa::{CertUsage, Matching, Selector};
use hickory_proto::rr::rdata::tsig::TsigError;
use hickory_proto::rr::rdata::{TLSA, TXT};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType, TSigner};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time;

use crate::config::{DnsClientConfig, DnsProtocol};
use crate::dns::tlsa::TlsaRecord;
use crate::error::{Error, Result};

/// Produce a clear error message from an error of a connection or a message.
fn dns_err(operation: &str, e: io::Error) -> Error {
    let detail = match e.kind() {
        io::ErrorKind::TimedOut => "request timed out".into(),
        io::ErrorKind::UnexpectedEof => "stream closed".into(),
        io::ErrorKind::Other => format!("{e}"),
        _ => format!("io error: {e}"),
    };
    Error::DnsUpdate(format!("{operation}: {detail}"))
}

/// The name of a response code or a TSIG error in the standards, such as
/// `NOTAUTH`.
fn mnemonic(code: impl Debug) -> String {
    format!("{code:?}").to_uppercase()
}

/// What to say of an answer that refuses the signature of the message.
fn signature_refusal(code: ResponseCode, error: TsigError) -> String {
    let reason = match error {
        TsigError::BadKey => ": the server has no key with this tsig_key_name and tsig_algorithm",
        TsigError::BadSig => ": the secret of the TSIG key differs from the server's",
        TsigError::BadTime => ": the clock of this host differs from the server's",
        _ => "",
    };
    let (code, error) = (mnemonic(code), mnemonic(error));
    format!("server responded with {code} and the TSIG error {error}{reason}")
}

/// Check the DNS response code from an update operation.
fn check_update_response(operation: &str, response: &DnsResponse) -> Result<()> {
    let code = response.response_code;
    match code {
        ResponseCode::NoError => Ok(()),
        ResponseCode::Refused => Err(Error::DnsUpdate(format!(
            "{operation}: update REFUSED by server (check TSIG key name, secret, and update-policy/allow-update in zone config)"
        ))),
        ResponseCode::NotAuth => Err(Error::DnsUpdate(format!(
            "{operation}: server is not authoritative for this zone (NOTAUTH)"
        ))),
        ResponseCode::NXRRSet => Err(Error::DnsUpdate(format!(
            "{operation}: prerequisite failed - RRset does not exist (NXRRSET)"
        ))),
        ResponseCode::YXRRSet => Err(Error::DnsUpdate(format!(
            "{operation}: prerequisite failed - RRset already exists (YXRRSET)"
        ))),
        ResponseCode::NotZone => Err(Error::DnsUpdate(format!(
            "{operation}: update name is not within the zone (NOTZONE)"
        ))),
        _ => Err(Error::DnsUpdate(format!(
            "{operation}: server responded with {code}"
        ))),
    }
}

/// DNS update client for RFC 2136 operations.
///
/// It signs every message, queries included, as a DNS server can choose its
/// view by the TSIG key.
pub struct DnsUpdater {
    stream: TcpStream,
    /// What the server sent and `receive` hasn't returned yet.
    received: Vec<u8>,
    signer: TSigner,
    timeout: Duration,
}

impl DnsUpdater {
    /// Connect to a DNS server with TSIG authentication.
    pub async fn connect(config: &DnsClientConfig, signer: TSigner) -> Result<Self> {
        let addr_str = format!("{}:{}", config.server, config.port);
        let addr: SocketAddr = addr_str
            .to_socket_addrs()
            .map_err(|e| Error::DnsUpdate(format!("failed to resolve DNS server {addr_str}: {e}")))?
            .next()
            .ok_or_else(|| {
                Error::DnsUpdate(format!("DNS server {addr_str} resolved to no addresses"))
            })?;

        tracing::debug!(%addr, server = %config.server, "resolved DNS server address");
        let timeout = Duration::from_secs(10);

        match config.protocol {
            DnsProtocol::Tcp => Self::connect_tcp(addr, signer, timeout).await,
            DnsProtocol::Udp => {
                tracing::warn!(
                    "UDP requested but using TCP for DNS updates (RFC 2136 recommendation)"
                );
                Self::connect_tcp(addr, signer, timeout).await
            }
        }
    }

    async fn connect_tcp(addr: SocketAddr, signer: TSigner, timeout: Duration) -> Result<Self> {
        let connect = async { time::timeout(timeout, TcpStream::connect(addr)).await? };
        let stream = connect
            .await
            .map_err(|e| dns_err("TCP connection failed", e))?;

        Ok(Self {
            stream,
            received: Vec::new(),
            signer,
            timeout,
        })
    }

    /// Sign a message, send it and return the answer, whose signature is
    /// checked. An answer that refuses the signature of the message is an
    /// error.
    async fn send(&mut self, operation: &str, message: Message) -> Result<DnsResponse> {
        let exchange = async { time::timeout(self.timeout, self.exchange(message)).await? };
        exchange.await.map_err(|e| dns_err(operation, e))
    }

    async fn exchange(&mut self, mut message: Message) -> io::Result<DnsResponse> {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default();
        let mut verifier = message
            .finalize(&self.signer, now.as_secs())
            .map_err(io::Error::other)?
            .ok_or_else(|| io::Error::other("the message has no signature"))?;

        let bytes = message.to_vec().map_err(io::Error::other)?;
        let mut framed = (bytes.len() as u16).to_be_bytes().to_vec();
        framed.extend(bytes);
        self.stream.write_all(&framed).await?;

        loop {
            let bytes = self.receive().await?;
            // The answer to a message that timed out can come late.
            if let Ok(response) = DnsResponse::from_buffer(bytes)
                && response.id == message.id
            {
                // An answer with such an error can have no signature itself.
                let refused = response.signature().and_then(|tsig| tsig.data.error);
                if let Some(error) = refused {
                    let refusal = signature_refusal(response.response_code, error);
                    return Err(io::Error::other(refusal));
                }
                return verifier
                    .verify(response.as_buffer())
                    .map_err(io::Error::other);
            }
        }
    }

    /// Return the next message from the server. A call that is canceled loses
    /// nothing of it.
    async fn receive(&mut self) -> io::Result<Vec<u8>> {
        loop {
            if let Some((length, rest)) = self.received.split_first_chunk()
                && let Some(message) = rest.get(..u16::from_be_bytes(*length).into())
            {
                let message = message.to_vec();
                self.received.drain(..length.len() + message.len());
                return Ok(message);
            }
            if self.stream.read_buf(&mut self.received).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }

    /// Add TXT records, each a name and its value, in one update of the zone
    /// (for ACME DNS-01 challenges). It changes nothing else at the names, so
    /// it succeeds even if stale records from a previous failed run are still
    /// present.
    pub async fn add_txt_records(
        &mut self,
        zone: &Name,
        records: &[(Name, &str)],
        ttl: u32,
    ) -> Result<()> {
        let mut message = txt_update(zone);
        for (name, value) in records {
            message.add_update(Record::from_rdata(name.clone(), ttl, txt_to_rdata(value)?));
        }
        let response = self.send("failed to add TXT record", message).await?;
        check_update_response("failed to add TXT record", &response)?;

        for (name, value) in records {
            tracing::debug!(%name, %value, "added TXT record");
        }
        Ok(())
    }

    /// Delete TXT records, each a name and its value, in one update of the zone
    /// (cleanup after ACME challenges). A record that the zone doesn't have is
    /// no error.
    pub async fn delete_txt_records(
        &mut self,
        zone: &Name,
        records: &[(Name, &str)],
    ) -> Result<()> {
        let mut message = txt_update(zone);
        for (name, value) in records {
            let mut record = Record::from_rdata(name.clone(), 0, txt_to_rdata(value)?);
            record.dns_class = DNSClass::NONE;
            message.add_update(record);
        }
        let response = self.send("failed to delete TXT record", message).await?;
        check_update_response("failed to delete TXT record", &response)?;

        for (name, _) in records {
            tracing::debug!(%name, "deleted TXT record");
        }
        Ok(())
    }

    /// Add a TLSA record next to those that the name has (for DANE
    /// pre-publication). Adding a record that is there already changes nothing.
    pub async fn add_tlsa_record(
        &mut self,
        zone: &Name,
        name: &Name,
        tlsa: &TlsaRecord,
        ttl: u32,
    ) -> Result<()> {
        let rdata = tlsa_to_rdata(tlsa);
        let record = Record::from_rdata(name.clone(), ttl, rdata);

        let message = append(record.into(), zone.clone(), false, true);
        let response = self.send("failed to add TLSA record", message).await?;
        check_update_response("failed to add TLSA record", &response)?;

        tracing::debug!(%name, rdata = %tlsa.to_rdata_string(), "added TLSA record");
        Ok(())
    }

    /// Replace all TLSA records at a name atomically (single RFC 2136 update).
    pub async fn replace_tlsa_records(
        &mut self,
        zone: &Name,
        name: &Name,
        records: &[TlsaRecord],
        ttl: u32,
    ) -> Result<()> {
        let mut message = empty_update(zone);

        // Delete all existing TLSA records at this name
        let mut delete = Record::update0(name.clone(), 0, RecordType::TLSA);
        delete.dns_class = DNSClass::ANY;
        message.add_update(delete.into_record_of_rdata());

        // Add new records in the same update
        for tlsa in records {
            let rdata = tlsa_to_rdata(tlsa);
            message.add_update(Record::from_rdata(name.clone(), ttl, rdata));
        }

        let response = self.send("failed to replace TLSA records", message).await?;
        check_update_response("failed to replace TLSA records", &response)?;

        tracing::debug!(%name, count = records.len(), "replaced TLSA records");
        Ok(())
    }

    /// Query TLSA records at a given name. There are none at a name that
    /// doesn't exist, and any other error code of the answer is an error.
    pub async fn query_tlsa(&mut self, name: &Name) -> Result<Vec<TlsaRecord>> {
        let mut options = DnsRequestOptions::default();
        options.use_edns = true;
        let query = Query::query(name.clone(), RecordType::TLSA);
        let (message, _) = DnsRequest::from_query(query, options).into_parts();
        let response = self.send("TLSA query failed", message).await?;
        let code = response.response_code;
        if !matches!(code, ResponseCode::NoError | ResponseCode::NXDomain) {
            let mnemonic = mnemonic(code);
            return Err(Error::DnsUpdate(format!(
                "TLSA query failed: server responded with {mnemonic} ({code})"
            )));
        }

        let mut records = Vec::new();
        for record in &response.answers {
            if let RData::TLSA(tlsa) = &record.data {
                records.push(TlsaRecord {
                    usage: tlsa.cert_usage.into(),
                    selector: tlsa.selector.into(),
                    matching_type: tlsa.matching.into(),
                    association_data: tlsa.cert_data.clone(),
                });
            }
        }

        Ok(records)
    }
}

/// An update of a zone that changes nothing yet.
fn empty_update(zone: &Name) -> Message {
    let mut message = Message::query();
    message.metadata.op_code = OpCode::Update;
    message.metadata.recursion_desired = false;

    let mut zone_query = Query::new();
    zone_query
        .set_name(zone.clone())
        .set_query_class(DNSClass::IN)
        .set_query_type(RecordType::SOA);
    message.add_zone(zone_query);
    message
}

/// The same with the EDNS record that hickory gives its updates.
fn txt_update(zone: &Name) -> Message {
    let mut message = empty_update(zone);
    message
        .edns
        .get_or_insert_with(Edns::new)
        .set_max_payload(DEFAULT_MAX_PAYLOAD_LEN)
        .set_version(0);
    message
}

/// Convert the value of a TXT record to hickory RData.
fn txt_to_rdata(value: &str) -> Result<RData> {
    TXT::try_from(value.to_string())
        .map(RData::TXT)
        .map_err(|e| Error::DnsUpdate(format!("invalid value of a TXT record: {e}")))
}

/// Convert our TlsaRecord to hickory RData.
fn tlsa_to_rdata(tlsa: &TlsaRecord) -> RData {
    let cert_usage = match tlsa.usage {
        0 => CertUsage::PkixTa,
        1 => CertUsage::PkixEe,
        2 => CertUsage::DaneTa,
        3 => CertUsage::DaneEe,
        n => CertUsage::Unassigned(n),
    };
    let selector = match tlsa.selector {
        0 => Selector::Full,
        1 => Selector::Spki,
        n => Selector::Unassigned(n),
    };
    let matching = match tlsa.matching_type {
        0 => Matching::Raw,
        1 => Matching::Sha256,
        2 => Matching::Sha512,
        n => Matching::Unassigned(n),
    };

    RData::TLSA(TLSA::new(
        cert_usage,
        selector,
        matching,
        tlsa.association_data.clone(),
    ))
}

#[cfg(test)]
pub mod tests {
    use hickory_proto::op::{MessageType, Metadata};
    use hickory_proto::rr::TSigResponseContext;
    use hickory_proto::rr::rdata::tsig::TsigAlgorithm;
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;

    use super::*;

    const NAME: &str = "_25._tcp.mail.example.com.";

    fn signer(key: &[u8]) -> TSigner {
        TSigner::new(
            key.to_vec(),
            TsigAlgorithm::HmacSha256,
            name("certforge."),
            300,
        )
        .unwrap()
    }

    /// The bytes of `answer`, signed with `key` as the answer to a signed
    /// message, after their length.
    fn signed(message: &Message, answer: Message, key: &[u8]) -> Vec<u8> {
        signed_with(message, answer, |id, time, mac| {
            TSigResponseContext::new(id, time, signer(key), mac, None)
        })
    }

    /// The bytes of `answer`, with the TSIG record that `context` makes from
    /// the ID of the answer, and the time and the MAC of the message, after
    /// their length.
    fn signed_with(
        message: &Message,
        mut answer: Message,
        context: impl FnOnce(u16, u64, Vec<u8>) -> TSigResponseContext,
    ) -> Vec<u8> {
        let tsig = &message.signature().expect("the message isn't signed").data;
        let context = context(answer.id, tsig.time, tsig.mac.to_vec());
        let signature = context.sign(&answer.to_vec().unwrap()).unwrap();
        answer.set_signature(signature);
        let answer = answer.to_vec().unwrap();
        [&(answer.len() as u16).to_be_bytes(), answer.as_slice()].concat()
    }

    /// The bytes of an answer of no error.
    fn answer(message: &Message, id: u16, key: &[u8]) -> Vec<u8> {
        let answer = Message::error_msg(id, message.op_code, ResponseCode::NoError);
        signed(message, answer, key)
    }

    /// Reads one message and checks its signature, by `certforge.` with the key
    /// `secret`.
    async fn read_message(stream: &mut TcpStream) -> Message {
        let length = stream.read_u16().await.unwrap();
        let mut bytes = vec![0; length.into()];
        stream.read_exact(&mut bytes).await.unwrap();
        signer(b"secret")
            .verify_message_byte(&bytes, None, true)
            .expect("the message isn't signed with the key");
        Message::from_vec(&bytes).unwrap()
    }

    /// Takes one update at `listener`, signed by `certforge.` with the key
    /// `secret`, answers that it is done, and returns it.
    pub async fn answer_update(listener: &TcpListener) -> Message {
        answer_update_with(listener, ResponseCode::NoError).await
    }

    /// The same with an answer of `code`.
    pub async fn answer_update_with(listener: &TcpListener, code: ResponseCode) -> Message {
        let connection = time::timeout(Duration::from_secs(5), listener.accept()).await;
        let (mut stream, _) = connection.expect("no update is sent").unwrap();
        let message = read_message(&mut stream).await;
        let answer = Message::error_msg(message.id, message.op_code, code);
        let answer = signed(&message, answer, b"secret");
        stream.write_all(&answer).await.unwrap();
        message
    }

    /// Connects an updater to a listener that takes one message, checks its
    /// signature, sends the parts that `answer` makes of it one after
    /// another, and returns it.
    async fn updater_with(
        answer: impl FnOnce(&Message) -> Vec<Vec<u8>> + Send + 'static,
    ) -> (DnsUpdater, JoinHandle<Message>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let received = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let message = read_message(&mut stream).await;

            for part in answer(&message) {
                stream.write_all(&part).await.unwrap();
                time::sleep(Duration::from_millis(20)).await;
            }
            message
        });
        let updater = DnsUpdater::connect_tcp(address, signer(b"secret"), Duration::from_secs(5))
            .await
            .unwrap();
        (updater, received)
    }

    /// The same with an answer of no error.
    async fn updater() -> (DnsUpdater, JoinHandle<Message>) {
        updater_with(|message| vec![answer(message, message.id, b"secret")]).await
    }

    fn name(name: &str) -> Name {
        Name::from_ascii(name).unwrap()
    }

    fn record(byte: u8) -> TlsaRecord {
        TlsaRecord {
            usage: 3,
            selector: 1,
            matching_type: 1,
            association_data: vec![byte; 32],
        }
    }

    /// Checks that a message updates `example.com` whatever its records are,
    /// and returns what it does: the class, the TTL and the data of each
    /// record.
    fn updates(message: &Message) -> Vec<(DNSClass, u32, RData)> {
        assert_eq!(message.op_code, OpCode::Update);
        assert_eq!(message.zones()[0].name(), &name("example.com."));
        assert_eq!(
            message.prerequisites(),
            [],
            "the update depends on what the server has"
        );
        message
            .updates()
            .iter()
            .map(|r| (r.dns_class, r.ttl, r.data.clone()))
            .collect()
    }

    #[tokio::test]
    async fn adds_a_tlsa_record_whatever_records_exist() {
        let (mut updater, received) = updater().await;
        updater
            .add_tlsa_record(&name("example.com."), &name(NAME), &record(1), 300)
            .await
            .unwrap();

        let message = received.await.unwrap();
        let expected = (DNSClass::IN, 300, tlsa_to_rdata(&record(1)));
        assert_eq!(updates(&message), [expected]);
        assert_eq!(message.updates()[0].name, name(NAME));
    }

    #[tokio::test]
    async fn replaces_the_tlsa_records_in_one_update() {
        let (mut updater, received) = updater().await;
        updater
            .replace_tlsa_records(&name("example.com."), &name(NAME), &[record(2)], 300)
            .await
            .unwrap();

        let message = received.await.unwrap();
        let expected = [
            (DNSClass::ANY, 0, RData::Update0(RecordType::TLSA)),
            (DNSClass::IN, 300, tlsa_to_rdata(&record(2))),
        ];
        assert_eq!(updates(&message), expected);
        assert!(message.updates().iter().all(|r| r.name == name(NAME)));
    }

    #[tokio::test]
    async fn adds_and_deletes_txt_records_in_one_update() {
        let zone = name("example.com.");
        let records = [
            (name("_acme-challenge.example.com."), "one"),
            (name("_acme-challenge.example.com."), "two"),
            (name("_acme-challenge.mail.example.com."), "three"),
        ];
        let names = records.each_ref().map(|(name, _)| name);
        let changes = |class, ttl| {
            records
                .each_ref()
                .map(|(_, value)| (class, ttl, txt_to_rdata(value).unwrap()))
        };

        let (mut client, received) = updater().await;
        client.add_txt_records(&zone, &records, 60).await.unwrap();
        let message = received.await.unwrap();
        assert_eq!(updates(&message), changes(DNSClass::IN, 60));
        assert!(message.updates().iter().map(|r| &r.name).eq(names));

        let (mut client, received) = updater().await;
        client.delete_txt_records(&zone, &records).await.unwrap();
        let message = received.await.unwrap();
        assert_eq!(updates(&message), changes(DNSClass::NONE, 0));
        assert!(message.updates().iter().map(|r| &r.name).eq(names));
    }

    #[tokio::test]
    async fn signs_a_query_too() {
        let (mut updater, received) = updater().await;
        updater.query_tlsa(&name(NAME)).await.unwrap();

        // The listener checked the signature.
        let message = received.await.unwrap();
        assert_eq!(message.op_code, OpCode::Query);
        assert_eq!(message.queries[0].name(), &name(NAME));
        assert_eq!(message.queries[0].query_type(), RecordType::TLSA);
    }

    #[tokio::test]
    async fn sends_each_message_with_the_flags_and_the_edns_of_its_kind() {
        let zone = name("example.com.");
        let mut edns = Edns::new();
        edns.set_max_payload(1232).set_version(0);
        let check = async |kind: &str, received: JoinHandle<Message>, op_code, expected| {
            let message = received.await.unwrap();
            let mut metadata = Metadata::new(message.id, MessageType::Query, op_code);
            metadata.recursion_desired = op_code == OpCode::Query;
            assert_eq!(message.metadata, metadata, "the flags of {kind}");
            assert_eq!(message.edns, expected, "the EDNS record of {kind}");
        };

        let (mut client, received) = updater().await;
        client
            .add_txt_records(&zone, &[(name(NAME), "value")], 60)
            .await
            .unwrap();
        check(
            "a TXT record added",
            received,
            OpCode::Update,
            Some(edns.clone()),
        )
        .await;

        let (mut client, received) = updater().await;
        client
            .delete_txt_records(&zone, &[(name(NAME), "value")])
            .await
            .unwrap();
        check(
            "a TXT record deleted",
            received,
            OpCode::Update,
            Some(edns.clone()),
        )
        .await;

        let (mut client, received) = updater().await;
        client
            .add_tlsa_record(&zone, &name(NAME), &record(1), 300)
            .await
            .unwrap();
        check(
            "a TLSA record added",
            received,
            OpCode::Update,
            Some(edns.clone()),
        )
        .await;

        let (mut client, received) = updater().await;
        client
            .replace_tlsa_records(&zone, &name(NAME), &[record(1)], 300)
            .await
            .unwrap();
        check("a replacement", received, OpCode::Update, None).await;

        let (mut client, received) = updater().await;
        client.query_tlsa(&name(NAME)).await.unwrap();
        check("a query", received, OpCode::Query, Some(edns)).await;
    }

    #[tokio::test]
    async fn returns_the_tlsa_records_of_the_answer() {
        let expected = TlsaRecord {
            usage: 2,
            selector: 0,
            matching_type: 1,
            association_data: vec![7; 32],
        };
        let rdata = tlsa_to_rdata(&expected);
        let (mut updater, _) = updater_with(move |message| {
            let mut answer = Message::response(message.id, message.op_code);
            answer.add_answer(Record::from_rdata(name(NAME), 300, rdata));
            vec![signed(message, answer, b"secret")]
        })
        .await;
        assert_eq!(updater.query_tlsa(&name(NAME)).await.unwrap(), [expected]);
    }

    #[tokio::test]
    async fn tells_an_answer_that_is_an_error_from_one_without_records() {
        let answered = async |code: ResponseCode| {
            let (mut updater, _) = updater_with(move |message| {
                let answer = Message::error_msg(message.id, message.op_code, code);
                vec![signed(message, answer, b"secret")]
            })
            .await;
            let records = updater.query_tlsa(&name(NAME)).await;
            records.map_err(|error| error.to_string())
        };
        for code in [ResponseCode::NoError, ResponseCode::NXDomain] {
            assert_eq!(answered(code).await, Ok(Vec::new()), "{code:?}");
        }
        for (code, expected) in [
            (ResponseCode::ServFail, "SERVFAIL (Server Failure)"),
            (ResponseCode::Refused, "REFUSED (Query Refused)"),
            (ResponseCode::NotAuth, "NOTAUTH (Not authorized)"),
        ] {
            let message =
                format!("DNS update failed: TLSA query failed: server responded with {expected}");
            assert_eq!(answered(code).await, Err(message), "{code:?}");
        }
    }

    #[tokio::test]
    async fn fails_when_the_server_refuses_an_update() {
        let refuse = |message: &Message| {
            let answer = Message::error_msg(message.id, message.op_code, ResponseCode::Refused);
            vec![signed(message, answer, b"secret")]
        };
        let refused = "update REFUSED by server (check TSIG key name, secret, and \
                       update-policy/allow-update in zone config)";
        let zone = name("example.com.");

        let (mut updater, _) = updater_with(refuse).await;
        let error = updater
            .add_tlsa_record(&zone, &name(NAME), &record(1), 300)
            .await
            .expect_err("a refused record counts as added");
        assert_eq!(
            error.to_string(),
            format!("DNS update failed: failed to add TLSA record: {refused}")
        );

        let (mut updater, _) = updater_with(refuse).await;
        let error = updater
            .replace_tlsa_records(&zone, &name(NAME), &[record(1)], 300)
            .await
            .expect_err("refused records count as replaced");
        assert_eq!(
            error.to_string(),
            format!("DNS update failed: failed to replace TLSA records: {refused}")
        );
    }

    #[tokio::test]
    async fn says_why_the_server_refuses_the_signature() {
        // The answers of BIND: the first two have an empty MAC.
        let unknown_key =
            |id, time, _| TSigResponseContext::unknown_key(id, time, name("certforge."));
        let bad_signature =
            |id, time, _| TSigResponseContext::bad_signature(id, time, signer(b"other"));
        let bad_time = |id, time, mac| {
            let error = Some(TsigError::BadTime);
            TSigResponseContext::new(id, time, signer(b"secret"), mac, error)
        };
        let accepted =
            |id, time, mac| TSigResponseContext::new(id, time, signer(b"secret"), mac, None);
        type Context = fn(u16, u64, Vec<u8>) -> TSigResponseContext;
        let cases: [(Context, &str, Option<&str>); 4] = [
            (
                unknown_key,
                "server responded with NOTAUTH and the TSIG error BADKEY: \
                 the server has no key with this tsig_key_name and tsig_algorithm",
                None,
            ),
            (
                bad_signature,
                "server responded with NOTAUTH and the TSIG error BADSIG: \
                 the secret of the TSIG key differs from the server's",
                None,
            ),
            (
                bad_time,
                "server responded with NOTAUTH and the TSIG error BADTIME: \
                 the clock of this host differs from the server's",
                None,
            ),
            (
                accepted,
                "server responded with NOTAUTH (Not authorized)",
                Some("server is not authoritative for this zone (NOTAUTH)"),
            ),
        ];
        for (context, query, update) in cases {
            let update = update.unwrap_or(query);
            let refuse = move |message: &Message| {
                let answer = Message::error_msg(message.id, message.op_code, ResponseCode::NotAuth);
                vec![signed_with(message, answer, context)]
            };
            assert_eq!(
                error(refuse).await,
                format!("DNS update failed: TLSA query failed: {query}")
            );

            let (mut updater, _) = updater_with(refuse).await;
            let result = updater
                .add_txt_records(&name("example.com."), &[(name(NAME), "value")], 60)
                .await;
            assert_eq!(
                result.unwrap_err().to_string(),
                format!("DNS update failed: failed to add TXT record: {update}")
            );
        }
    }

    #[tokio::test]
    async fn takes_its_answer_out_of_what_the_server_sends() {
        let (mut updater, _) = updater_with(|message| {
            let late = answer(message, message.id.wrapping_add(1), b"other");
            let answer = answer(message, message.id, b"secret");
            let (start, end) = answer.split_at(1);
            let (middle, end) = end.split_at(20);
            vec![[&late, start].concat(), middle.to_vec(), end.to_vec()]
        })
        .await;
        updater.query_tlsa(&name(NAME)).await.unwrap();
        assert!(updater.received.is_empty());
    }

    /// The error of a query that the server answers with `answer`.
    async fn error(answer: impl FnOnce(&Message) -> Vec<Vec<u8>> + Send + 'static) -> String {
        let (mut updater, _) = updater_with(answer).await;
        updater
            .query_tlsa(&name(NAME))
            .await
            .unwrap_err()
            .to_string()
    }

    #[tokio::test]
    async fn refuses_an_answer_signed_with_another_key() {
        assert_eq!(
            error(|message| vec![answer(message, message.id, b"other")]).await,
            "DNS update failed: TLSA query failed: hmac validation failure"
        );
    }

    #[tokio::test]
    async fn says_that_the_server_closed_the_connection() {
        assert_eq!(
            error(|_| Vec::new()).await,
            "DNS update failed: TLSA query failed: stream closed"
        );
    }

    #[tokio::test]
    async fn says_that_the_server_did_not_answer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let timeout = Duration::from_millis(50);
        let mut updater = DnsUpdater::connect_tcp(address, signer(b"secret"), timeout)
            .await
            .unwrap();
        assert_eq!(
            updater
                .query_tlsa(&name(NAME))
                .await
                .unwrap_err()
                .to_string(),
            "DNS update failed: TLSA query failed: request timed out"
        );
    }
}
