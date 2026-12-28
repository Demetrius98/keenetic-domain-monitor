use crate::model::*;
use anyhow::{Result, ensure};
use futures::{StreamExt, stream};
use hickory_proto::{
    op::{Message, MessageType, Query, ResponseCode},
    rr::{Name, RData, RecordType},
};
use std::{
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};

async fn exchange(server: SocketAddr, q: Message, tcp: bool) -> Result<Message> {
    let data = q.to_vec()?;
    let raw = if tcp {
        let mut s = TcpStream::connect(server).await?;
        s.write_u16(data.len() as u16).await?;
        s.write_all(&data).await?;
        let mut buf = vec![0; s.read_u16().await? as usize];
        s.read_exact(&mut buf).await?;
        buf
    } else {
        let sock = UdpSocket::bind(if server.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .await?;
        sock.connect(server).await?;
        sock.send(&data).await?;
        let mut buf = vec![0; 4096];
        let n = sock.recv(&mut buf).await?;
        buf.truncate(n);
        buf
    };
    let m = Message::from_vec(&raw)?;
    ensure!(
        m.id() == q.id() && m.message_type() == MessageType::Response && m.queries() == q.queries(),
        "Некорректный ответ DNS"
    );
    Ok(m)
}
async fn ask(
    domain: &str,
    server: SocketAddr,
    label: &str,
    kind: RecordType,
    tcp: bool,
    limit: Duration,
) -> Answer {
    let start = Instant::now();
    let mut a = Answer {
        server: format!("{label} · {}", server.ip()),
        transport: if tcp { "TCP" } else { "UDP" }.into(),
        kind: kind.to_string(),
        status: "error".into(),
        ..Default::default()
    };
    let mut name = match Name::from_utf8(format!("{domain}.")) {
        Ok(x) => x,
        Err(_) => return a,
    };
    let job = async {
        for _ in 0..6 {
            let mut q = Message::new();
            q.set_id(rand::random())
                .set_recursion_desired(true)
                .add_query(Query::query(name.clone(), kind));
            let r = exchange(server, q, tcp).await?;
            if r.truncated() {
                a.status = "truncated".into();
                a.detail = "TC · см. ответ TCP".into();
                break;
            }
            if r.response_code() != ResponseCode::NoError {
                a.detail = format!("{:?}", r.response_code());
                break;
            }
            let before = a.cname.len();
            for _ in 0..8 {
                let Some(rr) = r
                    .answers()
                    .iter()
                    .find(|rr| rr.name() == &name && rr.record_type() == RecordType::CNAME)
                else {
                    break;
                };
                if let Some(RData::CNAME(c)) = rr.data() {
                    let n = c.to_string();
                    ensure!(
                        a.cname.len() < 8 && !a.cname.contains(&n),
                        "Зацикленный CNAME"
                    );
                    a.cname.push(n);
                    name = c.0.clone();
                    a.ttl = Some(a.ttl.unwrap_or(rr.ttl()).min(rr.ttl()));
                }
            }
            for rr in r
                .answers()
                .iter()
                .filter(|x| x.name() == &name && x.record_type() == kind)
                .take(16)
            {
                match rr.data() {
                    Some(RData::A(x)) => a.ips.push(IpAddr::V4(x.0)),
                    Some(RData::AAAA(x)) => a.ips.push(IpAddr::V6(x.0)),
                    _ => continue,
                }
                a.ttl = Some(a.ttl.unwrap_or(rr.ttl()).min(rr.ttl()));
            }
            if !a.ips.is_empty() {
                a.status = "ok".into();
                a.detail = "NOERROR".into();
                break;
            }
            if before == a.cname.len() {
                a.status = "empty".into();
                a.detail = "Нет записи".into();
                break;
            }
        }
        Ok::<(), anyhow::Error>(())
    };
    match timeout(limit, job).await {
        Err(_) => a.detail = "Тайм-аут DNS".into(),
        Ok(Err(e)) => a.detail = e.to_string().chars().take(130).collect(),
        _ => {}
    }
    a.ms = start.elapsed().as_millis().max(1) as u64;
    a
}
pub async fn resolve(t: &Target, c: &Settings) -> Vec<Answer> {
    let mut servers = vec![("Keenetic", c.local_dns)];
    if c.compare {
        if let Some(ip) = c.provider {
            servers.push(("Провайдер", ip));
        }
        servers.push(("Cloudflare", "1.1.1.1".parse().unwrap()));
        servers.push(("Google", "8.8.8.8".parse().unwrap()));
    }
    let mut jobs = vec![];
    for (label, ip) in servers {
        for family in [RecordType::A, RecordType::AAAA] {
            if family == RecordType::AAAA && !t.ipv6 {
                continue;
            }
            for tcp in [false, true] {
                jobs.push(ask(
                    &t.name,
                    (ip, 53).into(),
                    label,
                    family,
                    tcp,
                    Duration::from_secs(c.timeout),
                ));
            }
        }
    }
    stream::iter(jobs).buffered(4).collect().await
}
#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::{Record, rdata::A};

    fn question() -> Message {
        let mut q = Message::new();
        q.set_id(73).add_query(Query::query(
            Name::from_ascii("example.org.").unwrap(),
            RecordType::A,
        ));
        q
    }

    fn reply(request: &[u8]) -> Result<Vec<u8>> {
        let mut msg = Message::from_vec(request)?;
        let name = msg.queries()[0].name().clone();
        msg.set_message_type(MessageType::Response)
            .add_answer(Record::from_rdata(
                name,
                120,
                RData::A(A::new(192, 0, 2, 1)),
            ));
        Ok(msg.to_vec()?)
    }

    #[tokio::test]
    async fn udp_and_tcp_return_the_same_answer() -> Result<()> {
        let udp = UdpSocket::bind("127.0.0.1:0").await?;
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let udp_addr = udp.local_addr()?;
        let tcp_addr = tcp.local_addr()?;
        let server = async {
            let mut buf = [0; 512];
            let (n, src) = udp.recv_from(&mut buf).await?;
            udp.send_to(&reply(&buf[..n])?, src).await?;
            let (mut client, _) = tcp.accept().await?;
            let len = client.read_u16().await? as usize;
            ensure!(len <= buf.len(), "oversized fixture request");
            client.read_exact(&mut buf[..len]).await?;
            let response = reply(&buf[..len])?;
            client.write_u16(response.len() as u16).await?;
            client.write_all(&response).await?;
            Ok::<_, anyhow::Error>(())
        };
        let checks = async {
            let a = exchange(udp_addr, question(), false).await?;
            let b = exchange(tcp_addr, question(), true).await?;
            assert_eq!(a.answers(), b.answers());
            assert_eq!(a.answers().len(), 1);
            assert_eq!(a.answers()[0].ttl(), 120);
            assert_eq!(a.answers()[0].data(), Some(&RData::A(A::new(192, 0, 2, 1))));
            Ok::<_, anyhow::Error>(())
        };
        timeout(Duration::from_secs(5), async {
            tokio::try_join!(server, checks)
        })
        .await??;
        Ok(())
    }

    #[tokio::test]
    async fn wrong_id_or_question_is_rejected() -> Result<()> {
        let sock = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = sock.local_addr()?;
        for mismatch_id in [true, false] {
            let server = async {
                let mut buf = [0; 512];
                let (_, src) = sock.recv_from(&mut buf).await?;
                let mut msg = question();
                msg.set_message_type(MessageType::Response);
                if mismatch_id {
                    msg.set_id(74);
                } else {
                    msg.queries_mut()[0].set_query_type(RecordType::AAAA);
                }
                sock.send_to(&msg.to_vec()?, src).await?;
                Ok::<_, anyhow::Error>(())
            };
            let (sent, received) = timeout(Duration::from_secs(5), async {
                tokio::join!(server, exchange(addr, question(), false))
            })
            .await?;
            sent?;
            assert_eq!(received.unwrap_err().to_string(), "Некорректный ответ DNS");
        }
        Ok(())
    }

    #[tokio::test]
    async fn echo_question_rejected() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0; 512];
            let (n, a) = sock.recv_from(&mut b).await.unwrap();
            sock.send_to(&b[..n], a).await.unwrap();
        });
        let mut q = Message::new();
        q.add_query(Query::query(
            Name::from_ascii("example.org.").unwrap(),
            RecordType::A,
        ));
        assert!(exchange(peer, q, false).await.is_err());
    }
}

#[cfg(test)]
#[path = "../tests/rust/dns.rs"]
mod regression;
