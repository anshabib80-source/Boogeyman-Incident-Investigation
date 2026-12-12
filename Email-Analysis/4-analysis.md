# 📧 Email Analysis

## 1. Overview

Julianne Westcott, a finance employee at Quick Logistics LLC, received a follow-up email about an unpaid invoice from a company calling itself B Packaging Inc. The attachment was not an invoice.

This stage covers the raw message, the headers the receiving provider recorded, the attachment part and what the recipient actually saw.

---

## 2. Lab Objective

* Identify the sender and the recipient.
* Read the authentication results the receiving mail provider recorded.
* Recover the attachment name, its size and how it was protected.
* Establish what the message asked the recipient to do.

---

## 3. Artefacts and Tools

The room provides three artefacts: `dump.eml`, `powershell.evtx` and `capture.pcapng`. This stage uses `dump.eml` only.

![Email headers in the terminal and the artefact set](./terminal-dump-eml-authentication-results.jpg)

`ls` in `~/Desktop/artefacts` lists `capture.pcapng`, `dump.eml`, `evtx2json`, `powershell.evtx` and `powershell.json`, so the event logs and the packet capture were exported next to the message.

---

## 4. Message Headers

`cat dump.eml` shows the receiving chain, newest first:

* `Authentication-Results: spf=pass (sender IP is 15.235.99.80) smtp.mailfrom=bpakcaging.xyz; dkim=pass (signature was verified) header.d=bpakcaging.xyz; dmarc=bestguesspass action=none header.from=bpakcaging.xyz; compauth=pass reason=109`
* `Received-SPF: Pass (protection.outlook.com: domain of bpakcaging.xyz designates 15.235.99.80 as permitted sender) receiver=protection.outlook.com; client-ip=15.235.99.80; helo=pa80.mxout.mta1.net; pr=C`
* `Received: from pa80.mxout.mta1.net (15.235.99.80) by BN8NAM04FT033.mail.protection.outlook.com (10.13.161.53) with Microsoft SMTP Server (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) id 15.20.6002.13 via Frontend Transport; Fri, 13 Jan 2023 09:25:31 +0000`
* then `BN9PR03CA0626.namprd03.prod.outlook.com` at 09:25:33 and `KL1PR06MB6210.apcprd06.prod.outlook.com` at 09:25:35, both +0000
* `X-IncomingTopHeaderMarker:` with `SizeAsReceived:1595; Count:13`

---

## 5. What the Authentication Results Show

SPF passed because `15.235.99.80` is named as a permitted sender in the SPF record for `bpakcaging.xyz`. DKIM passed because the signature on the message was made with a key belonging to `bpakcaging.xyz`. DMARC was evaluated and returned `action=none`, so nothing was quarantined or rejected.

Every check that passed passed for the sender's own domain. Authentication tells the receiving provider that the message really came from `bpakcaging.xyz`, not that the domain is trustworthy. The sending host introduced itself as `pa80.mxout.mta1.net`.

---

## 6. The Message as the Recipient Saw It

![Invoice email opened in Thunderbird](./thunderbird-invoice-email-arthur-griffin.jpg)

* **From:** `Arthur Griffin <agriffin@bpakcaging.xyz>`
* **To:** `Julianne Westcott <julianne.westcott@hotmail.com>`
* **Subject:** `Collection for Quick Logistics LLC - Jan 2023`
* **Date shown:** 1/13/23, 09:25

The body is a short payment follow-up: document #39586972 is due for payment on January 20, 2023, and Julianne is asked to confirm that everything is on track. It closes with "You may use this code to view the encrypted file: `Invoice2023!`".

The signature block gives Arthur Griffin as Collections Officer at B Packaging Inc., with `agriffin@bpakcaging.xyz` and `https://bpakcaging.xyz`.

The attachment bar reads `1 attachment: Invoice.zip 908 bytes`, and the Save Attachment dialog is open on `~/Desktop/artefacts`, where the saved `Invoice.zip` is 1.2 kB and modified 14 Jan 2023 at 12:39.

The password in the body is what makes the attachment look ordinary: a protected invoice is a normal thing in accounts payable, and the password arrives in the same email, so the recipient has no reason to stop.

---

## 7. The Attachment Part

![MIME part carrying Invoice.zip](./mime-part-invoice-zip-base64.jpg)

The tail of the MIME body shows an HTML signature block whose unsubscribe link points at `http://tracking.bpakcaging.xyz/tracking/unsubscribe?...`, followed by the attachment part:

* `Content-Type: application/zip`
* `Content-Disposition: attachment; filename="Invoice.zip"; size=908`
* `Content-Transfer-Encoding: base64`

The archive is 908 bytes, small enough to hold a single shortcut and nothing else.

---

## 8. Findings

| Question | Answer |
| --- | --- |
| Sender address | `agriffin@bpakcaging.xyz` |
| Recipient address | `julianne.westcott@hotmail.com` |
| Attachment name | `Invoice.zip`, 908 bytes |
| Attachment protection | Password protected, password in the message body |
| Third party relay from the DKIM-Signature and List-Unsubscribe headers | Not recorded in the evidence. The header block shown is `Authentication-Results`, `Received-SPF` and `Received`; no `DKIM-Signature` or `List-Unsubscribe` header is visible, and `Authentication-Results` reports `header.d=bpakcaging.xyz`, so the verified signature belongs to the sender's own domain. The only unsubscribe link visible is on `tracking.bpakcaging.xyz` |

---

## 9. What the Evidence Does Not Show

* The `DKIM-Signature` and `List-Unsubscribe` header blocks themselves.
* `Return-Path` or any envelope sender beyond `smtp.mailfrom=bpakcaging.xyz`.
* The rest of the `Received` chain, from the mailbox provider inward.
* What the `tracking.bpakcaging.xyz` link returned if it was followed.

---

## 10. Key Takeaways

* A message can pass SPF, DKIM and DMARC and still be malicious: the checks only prove which domain sent it.
* `dmarc=bestguesspass action=none` means the provider evaluated the policy and did not enforce it.
* A password protected archive with the password in the same email defeats scanning and looks routine to a finance team.
* The signature block sits on the sender's own domain, so there is no address mismatch for the recipient to notice.

---

## 11. Lab Environment

* **Platform:** TryHackMe
* **Analysis Tools:** Thunderbird, `cat`, unzip
* **Artefact:** `dump.eml`
* **Focus:** Phishing email analysis and attachment identification

---

## 12. Disclaimer

This project was conducted in a controlled cybersecurity learning environment for educational and defensive security analysis purposes.
