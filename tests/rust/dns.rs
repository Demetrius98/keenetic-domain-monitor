use super::*;
use hickory_proto::rr::{
    Record,
    rdata::{A, AAAA, CNAME},
};

async fn query(kind: RecordType, replies: Vec<Message>) -> Result<Answer> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let addr = socket.local_addr()?;
    let serve = async {
        for mut reply in replies {
            let mut buf = [0; 512];
            let (n, peer) = socket.recv_from(&mut buf).await?;
            let q = Message::from_vec(&buf[..n])?;
            reply
                .set_id(q.id())
                .set_message_type(MessageType::Response)
                .add_query(q.queries()[0].clone());
            socket.send_to(&reply.to_vec()?, peer).await?;
        }
        Ok::<_, anyhow::Error>(())
    };
    let (sent, answer) = timeout(Duration::from_secs(5), async {
        tokio::join!(
            serve,
            ask(
                "site.example",
                addr,
                "Keenetic",
                kind,
                false,
                Duration::from_secs(3)
            )
        )
    })
    .await?;
    sent?;
    Ok(answer)
}

#[tokio::test]
async fn aliases_use_minimum_ttl_and_only_matching_records() -> Result<()> {
    let first = Name::from_ascii("site.example.")?;
    let last = Name::from_ascii("edge.example.")?;
    let mut alias = Message::new();
    alias.add_answer(Record::from_rdata(
        first.clone(),
        45,
        RData::CNAME(CNAME(last.clone())),
    ));
    let mut data = Message::new();
    data.add_answer(Record::from_rdata(
        first.clone(),
        1,
        RData::A(A::new(192, 0, 2, 2)),
    ));
    data.add_answer(Record::from_rdata(
        last,
        120,
        RData::A(A::new(192, 0, 2, 1)),
    ));
    let a = query(RecordType::A, vec![alias, data]).await?;
    assert_eq!(a.cname, ["edge.example."]);
    assert_eq!(a.ips, vec![IpAddr::from([192, 0, 2, 1])]);
    assert_eq!(a.ttl, Some(45));
    assert_eq!(a.status, "ok");
    let mut v6 = Message::new();
    let ip = "2001:db8::1".parse()?;
    v6.add_answer(Record::from_rdata(first, 60, RData::AAAA(AAAA(ip))));
    let a = query(RecordType::AAAA, vec![v6]).await?;
    assert_eq!(a.ips, [IpAddr::V6(ip)]);
    assert_eq!(a.ttl, Some(60));
    Ok(())
}

#[tokio::test]
async fn distinguish_empty_truncated_negative_loop_and_timeout() -> Result<()> {
    let mut tc = Message::new();
    tc.set_truncated(true);
    let mut nx = Message::new();
    nx.set_response_code(ResponseCode::NXDomain);
    let mut cycle = Message::new();
    let name = Name::from_ascii("site.example.")?;
    cycle.add_answer(Record::from_rdata(
        name.clone(),
        1,
        RData::CNAME(CNAME(name)),
    ));
    for (reply, status, detail) in [
        (Message::new(), "empty", "Нет записи"),
        (tc, "truncated", "TCP"),
        (nx, "error", "NXDomain"),
        (cycle, "error", "Зацикленный CNAME"),
    ] {
        let a = query(RecordType::A, vec![reply]).await?;
        assert_eq!(a.status, status);
        assert!(a.detail.contains(detail));
        assert!(a.ips.is_empty());
    }
    let silent = UdpSocket::bind("127.0.0.1:0").await?;
    let a = ask(
        "site.example",
        silent.local_addr()?,
        "Test",
        RecordType::A,
        false,
        Duration::from_millis(40),
    )
    .await;
    assert_eq!(a.detail, "Тайм-аут DNS");
    Ok(())
}

#[tokio::test]
async fn resolver_plans_each_transport_and_family() -> Result<()> {
    // Invalid label stops every query before opening any socket.
    let mut target = Target {
        name: format!("{}.example", "a".repeat(64)),
        ..Default::default()
    };
    let mut cfg = Settings {
        compare: true,
        provider: Some([192, 0, 2, 1].into()),
        ..Default::default()
    };
    let answers = resolve(&target, &cfg).await;
    assert_eq!(answers.len(), 16);
    for group in answers.chunks_exact(4) {
        assert_eq!(
            group
                .iter()
                .map(|a| (a.kind.as_str(), a.transport.as_str()))
                .collect::<Vec<_>>(),
            [("A", "UDP"), ("A", "TCP"), ("AAAA", "UDP"), ("AAAA", "TCP")]
        );
        assert!(group.iter().all(|a| a.status == "error" && a.ms == 0));
    }
    cfg.compare = false;
    target.ipv6 = false;
    let local = resolve(&target, &cfg).await;
    assert_eq!(local.len(), 2);
    assert!(
        local
            .iter()
            .all(|a| a.server.starts_with("Keenetic") && a.kind == "A")
    );
    Ok(())
}
