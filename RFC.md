# Time-bound data lending protocol: RFC draft v0.3

Dec 31, 2026 · Richard Kendall

## Abstract

Time-Bound Data Lending (TBDL) lets a person lend encrypted personal data to an online business for a fixed window. The business stores only ciphertext. An attested virtual machine (VM), which the business may host, fetches the keys, acts on the data and returns only the agreed results. Independent key nodes approve each use, and erase their key shares when the lease ends.

The aim is that data stolen from the business is useless. Copied files reveal nothing, even with the business’s own key store, and after `not_after` live access reveals nothing new either. This fails if:

- Enough key nodes are compromised before they erase their shares, and the thief also has the business’s files and the VM’s own private key.
- The VM’s hardware or approved code is broken while the lease is running.
- The underlying cryptography is broken.

TBDL does not control data that a lease releases in raw form. It does limit what any one party can put together: data is lent in separate leases, so that nobody holds both who a person is and something else about them, and records at different parties join only through references made for one transaction. An onward party that needs personal data, such as a courier, holds its own lease, signed by the owner at the same checkout.

**Status:** discussion draft, revised after a test build on AWS Nitro Enclaves (see Appendix F). It has had no cryptographic review and has not been submitted to any standards body. The capitalised words MUST, SHOULD and MAY are normative, as in RFC 2119 and RFC 8174.

**How this document is organised:** Part 1 is the protocol. Part 2 holds the appendices: one way to publish enrolment keys (DNSSEC), platform notes, a worked example, compliance notes, related work and the test build. v0.3 reorganises v0.2 for reading; the protocol is unchanged.

## TBDL at a glance

Decryption needs two secrets, and neither sits with the business:

- **K\_neg**, a secret sealed to the VM’s own key at checkout. Only the attested VM can open it, so stolen files and colluding nodes cannot decrypt.
- **S\_b**, a secret split between n key nodes so that any t can rebuild it. The nodes release their shares only to the attested VM, for one allowed operation, inside the lease’s window, and erase them when the lease ends.

![TBDL architecture: roles and what passes between them](architecture.png)

A lease runs in three phases:

1. **Set up:** the owner’s wallet checks the VM’s proofs, both parties sign the lease, and the wallet seals K\_neg to the VM and one set of shares to each node. The business stores the encrypted data and the sealed K\_neg.
2. **Grant:** for each use, the VM proves what it is running, with a fresh nonce from each node. Each node checks the lease, its own clock, the operation and the budget, then seals its shares to the VM. The VM decrypts, runs the one operation and returns only its typed output.
3. **End:** at `not_after`, or when the owner revokes the lease, the nodes stop granting and erase their shares. From then on no key exists.

Two sets of rules sit on top: operations are fixed in the lease, and no lease or output may join who a person is with where they live or other facts about them. A party that needs the address, such as a courier, gets its own lease at the same checkout.

# Part 1: Protocol

## Problem and scope

A key cannot expire. Decryption depends only on the key and the ciphertext, so anyone who keeps both can decrypt at any later date. Mixing a signed timestamp into the key does not help, because the timestamp can be saved and replayed. Expiry therefore has to be enforced by parties who withhold something.

The main use case is a member of the public giving personal data to an online business for a specific need, such as delivering one order. The need ends, but the data usually stays and is exposed in a later breach.

**In scope:** negotiating a lease, attesting the VM, releasing keys per use, limiting use, revocation and compliance evidence.

**Out of scope:** offline processing, model training, the customer’s app experience, and establishing a lawful basis for sharing the data.

| Term | Meaning |
| --- | --- |
| Owner | The person lending the data; their wallet app signs the lease |
| Processor | The business borrowing the data for a stated purpose |
| Recipient | A third party named in the lease that the VM may send data to |
| Onward party | A business that needs personal data to finish the job, such as a courier; it holds its own lease |
| Lease | Signed terms: what, who, when, which operations, which outputs |
| Batch | The smallest unit of data with its own key |
| Grant | One authorised run of an operation over named batches |
| Key node | An independent operator holding key shares and checking its own clock |
| Gatekeeper | Standard code in the VM that fetches keys, decrypts and filters outputs |
| Operation | Approved code that acts on the data, such as shipping a parcel |
| Input | A value supplied at grant time to a check, such as a code given at the door |
| Field class | What a lent field is: an identifier, a locator, another attribute, or an episodic reference (see Keeping identity apart) |

## Threat model

The attacker is a thief, and the processor is assumed to be honest but fallible. It will not attack its own VM, but it may be breached, keep data too long, or employ someone who misuses their access.

| Party | Assumed able to | Assumed unable to |
| --- | --- | --- |
| Thief with copied files | Hold all ciphertext, logs, backups and the processor’s key store | Obtain the VM’s private key |
| Intruder or rogue employee | Run approved operations during the lease, within budget | Change the VM code, or read its protected memory |
| Processor | Make mistakes and suffer breaches | Mount a physical attack on its own VM |
| Key nodes | Fail or be corrupted, up to t − 1 of n | Reach t corrupted before shares are erased |
| Outsider | Read and alter all traffic | Break standard cryptography |

This assumption about the processor matters. The [TEE.fail](https://tee.fail/) researchers used a memory-bus interposer costing under US$1,000 to extract an Intel attestation key and forge a TDX quote. Leases therefore name the processor’s enrolled VMs, so that a thief cannot move stolen files and keys to hardware they control. A processor that is not trusted needs the stricter profile described under Operations.

The default is n = 3 and t = 2. Service continues with one node offline. Compromising two nodes before expiry is still not enough to decrypt, because the VM’s private key is also needed.

## Lease

The time window lives in the signed lease, and every batch key is bound to that lease. Changing any term changes the key, so decryption fails.

| Lease field | Content |
| --- | --- |
| `lease_id`, `version` | Unique identifier and protocol version |
| `owner`, `processor` | Public keys of both parties |
| `purpose` | Why the data is lent |
| `not_before`, `not_after` | The window, in UTC |
| `operations` | Each allowed operation: its kind, the fields it reads, its exact parameters, the shape of any input, and its permitted outputs |
| `fields` | Every field the lease lends, by batch, with its class |
| `recipients` | Named third parties and their public keys |
| `issuers` | Who must have signed the data, where the processor needs proof it is genuine |
| `gatekeeper_hash` | Accepted gatekeeper build, including its operations; it MUST be on the business’s approved list |
| `hardware_roots`, `platforms` | Accepted hardware makers, and the processor’s enrolled VMs |
| `budget` | Maximum grants, and grants in flight (a grant ends with a “done” message or a timeout) |
| `nodes`, `threshold` | The n key nodes and the number t needed |
| `share_root` | Hash of the table of commitments to every key share |
| `vm_key`, `enrolment_key` | The public key held inside the enrolled VMs, and the business’s offline key that enrolled them |
| `domain` | The business’s domain, where its enrolment key is published |

Parameters MUST be fixed in the lease. If a business could vary them, a few questions such as “is income above X?” would reveal the exact value.

The owner signs the lease and the processor countersigns it. Everything signed MUST be encoded as canonical JSON: sorted keys, no spaces, UTF-8, integers only (RFC 8785 restricted to integers), with every time in whole milliseconds since 1970 UTC. Python and JavaScript otherwise print the same values differently, which breaks signatures.

## Key schedule

For each lease, the owner generates:

- **A negotiated secret, K\_neg:** 256 random bits, sealed to the VM key. The processor stores it but cannot open it. It ensures that neither colluding nodes nor stolen files can decrypt.
- **A network secret per batch, S\_b:** 256 random bits, split with Shamir’s scheme so that any t of n nodes can rebuild it. It ensures that the processor alone cannot decrypt.

```latex
K_b = \mathrm{HKDF}\big(\mathrm{salt}=H(\mathrm{lease}),\ \mathrm{ikm}=K_{neg} \,\|\, S_b,\ \mathrm{info}=\text{"TBDL-v1 batch"} \,\|\, b\big)
```

Requirements:

- The owner MUST generate new secrets and re-encrypt the data for every lease. Reusing a key would let one lease open another’s data.
- Each batch MUST use authenticated encryption, with the lease hash and batch number as associated data.
- Shares MUST be sealed separately to each node with HPKE ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html)), with the lease hash in its `info` input.
- Nodes MUST erase all shares for a lease at `not_after` or on revocation, including from backups.

## The VM key

The VM key binds a lease to the business’s own VMs, so a genuine VM run by anyone else cannot decrypt. It is a key pair generated inside the VM, and its private half MUST never leave protected memory except as set out below.

1. **Attest:** the hardware signs Evidence that this VM, running the agreed gatekeeper, holds the key. The VM MUST attest afresh when asked, because verifiers refuse Evidence older than their freshness bound.
2. **Enrol:** the business signs the VM’s hardware identity with an offline enrolment key. This key MUST be separate from the key that signs requests.
3. **Share:** a business SHOULD run at least two enrolled VMs with the same VM key. Before a transfer, each VM MUST verify the other’s Evidence and enrolment. Checking both ways stops a thief from obtaining the key, or planting one they know.
4. **Restart:** a VM MAY save its key, encrypted under a key that only the same chip running the same code can derive. Platforms differ here (see Appendix B).
5. **Rotate:** VMs SHOULD create a new key at regular intervals for new leases, and erase each old key once its last lease ends.

New gatekeeper code cannot recover an old key. The previous version has to keep running until its leases end.

If every VM holding the key is lost, the data cannot be recovered and the owner must be asked again. This is deliberate, because any backup outside the VMs would be a target for theft.

## Enrolment

Nodes and wallets must know which VMs and which gatekeeper builds the business has approved, from a source that a thief who controls the business’s servers cannot change.

Requirements:

- Nodes MUST obtain the enrolment key, and the lists of approved and revoked gatekeeper builds signed by it, from a source the processor’s own servers cannot forge, and refuse any lease that uses a different key.
- Nodes MUST check that the enrolment key has signed every VM named in a lease.
- Nodes MUST refuse a lease or grant whose gatekeeper build is not on the signed approved list, or is on the signed revocation list. Without the approved list, a modified gatekeeper could name its own hash in a lease. Nodes MUST keep every revocation list they have seen, so deleting the list from a hacked website undoes nothing.
- A change of enrolment key that the old key has not signed MUST NOT take effect at once, so that the business can notice and stop it.

Appendix A sets out one way to meet these requirements, using DNSSEC and a well-known file. The test build used it.

## Protocol flow

Every grant needs fresh approval from at least t nodes, so stopping approval stops decryption.

### Setting up a lease

1. The processor offers its terms and its VM key, with proof for every enrolled VM that holds that key. Where an onward party will see personal data, the offer also carries that party’s terms and proofs (see Parallel leases).
2. The owner’s wallet checks each proof. It MUST refuse unless every VM is genuine, runs an approved gatekeeper, is signed by the enrolment key and holds the same VM key.
3. The wallet checks the lease’s field classes and operation rules (see Operations, and Keeping identity apart) and refuses a lease that breaks them. Nodes check them again.
4. Both parties sign the lease.
5. The wallet seals K\_neg to the VM key and one set of shares to each node.
6. The wallet delivers the encrypted batches and the sealed K\_neg to the processor, which stores them as it likes.

### Running a grant

1. The VM boots, and the hardware measures the gatekeeper and its operations.
2. The processor names an operation, and any input the operation takes, and signs the request. The gatekeeper creates a temporary key pair and collects a random nonce from each node.
3. The hardware signs Evidence covering the gatekeeper hash. Its report data holds a hash of the temporary public key, lease hash, operation, parameters, input, batch list and all node nonces. The hash keeps it within the hardware’s size limit.
4. Each node independently checks the request against the table below. If every check passes, it records the grant as in flight and seals its shares, with a one-time “done” token, to the temporary public key.
5. The gatekeeper opens the sealed K\_neg with the VM key. It SHOULD do this before contacting any node, so that a VM without the key does not spend the budget.
6. The gatekeeper checks each share against its commitment, rebuilds the batch keys and decrypts the batches. Where `issuers` applies, it verifies the issuer’s signature. Any reply it cannot read, or a share that fails its commitment, counts as that node’s refusal, and the gatekeeper goes on to the next node.
7. The operation runs on only the fields the lease says it reads. Anything it sends to a recipient is sealed to that recipient’s key and padded to a fixed block size, so the processor’s network can read neither its content nor its length. An identifier the business needs back, such as a tracking number, is made inside the VM and sealed in with the delivery, because the recipient may be offline.
8. The gatekeeper checks each output’s type and returns only the permitted outputs. It then sends each approving node its “done” token, tells every other node to release the nonce it issued, and erases the keys and plaintext.

| Node check | Refuse when |
| --- | --- |
| Lease | A signature is invalid, or the lease is revoked |
| Time | The node’s own clock is outside the window |
| Requester | The request is not signed by the processor |
| Freshness | The node’s own nonce is missing or already used |
| Platform | The hardware is not genuine, or the VM is not enrolled in the lease |
| Code | The gatekeeper hash differs from the lease, or is on the revocation list |
| Operation | The operation, parameters or batches differ from the lease |
| Input | The input’s names differ from the shape the lease states, or a value is not text of at most 256 characters |
| Fields | The data does not match the fields the lease declares (checked by the gatekeeper after decryption) |
| Budget | The grant would exceed the total or in-flight limit; each try of a check with input counts |

Each node keeps its own counters; nodes do not coordinate. A nonce a node issued but was never asked to use MUST be released or expire quickly. Otherwise a delayed copy of the request can spend that node’s budget, although it cannot read anything.

### Ending a lease

- **Expiry:** each node refuses new grants and erases its shares at `not_after`.
- **Revocation:** the owner MAY end a lease early with a signed notice. It takes effect once more than n − t nodes have acted on it. Where the owner signed parallel leases, “Stop access now” sends one notice per lease, each to that lease’s nodes.
- **Closure:** each node issues a signed statement of grants made and shares erased. This is a claim by the node, not proof of erasure.

### Parallel leases for onward parties

A business often needs someone else to finish the job: a courier needs the address. Rather than letting the business’s VM send plaintext onwards, the owner’s wallet signs one lease per party that will see personal data, all at the same checkout.

1. The business’s offer names the onward party and carries that party’s terms and VM proofs. The wallet checks them as it checks the business’s own.
2. Each lease holds only that party’s batches, split by the rules in Keeping identity apart.
3. Each lease is encrypted for that party’s own attested VM, and its shares are sealed to the nodes it names. The same node network MAY serve both leases.
4. Each lease SHOULD use a fresh owner key, so the parties cannot link the leases by key.
5. The wallet hands the onward party’s envelope to the business, which stores it unopened and forwards it when needed. It cannot read it: its VM lacks that lease’s key.
6. The onward party runs its own operations under its own lease, with the same node checks. Its outputs return to the business.

No delegation is needed, because every lease carries the owner’s signature, and the owner can end each one directly. The onward party must be known at checkout, or chosen from a short list the owner signs. Its VM key must also last until the work is done, which is an open issue for leases held for days. Appendix C works through a shop and a courier.

## Operations

Operations act on the data inside the VM, so the business gets the outcome without holding the data. Decrypted data that never enters the business’s systems cannot leak through their logs, exports or backups.

| Kind | What the VM does | What the business sees |
| --- | --- | --- |
| Act | Sends data to a named recipient, sealed to its key | A receipt of fixed format, such as a tracking number or “sent” |
| Check | Tests a field against a value fixed in the lease, or against input given at grant time | Yes or no |
| Band | Picks one label from a list fixed in the lease | One label, such as “25–64” |
| Release | Hands over a listed field | The raw value, with no further control |

Requirements:

- Every operation MUST state in the lease its kind (act, check, band or release) and the fields it reads. The gatekeeper MUST refuse a lease that misstates them, and give the operation only those fields.
- Raw release MUST be listed field by field in the lease, so the owner can see what they are giving up.
- An operation MUST read only fields the lease lends, and every rule in Keeping identity apart applies to it.
- **One test per field:** a lease MUST NOT list more than one check or band on the same field. “Over 18?”, “over 19?” and so on would together reveal the value. Several leases can still do this (see Security considerations).
- **Typed outputs:** a check MUST return true or false, a band one label from its list, and an act a receipt of fixed format. Naming the outputs is not enough: an output called `answer` could carry a birth date.
- **Input:** only a check MAY take input at grant time, in a shape the lease states, such as `{"code": "text"}`. The input MUST be bound into the Evidence. Each try spends one grant, so guessing is bounded by the budget.
- Operations MUST NOT have access to keys, persistent storage, or any network destination other than named recipients.
- Trained model weights MUST NOT be an output, because they can memorise personal data and never expire.

### Profiles

| Profile | Use it when | Additional rules |
| --- | --- | --- |
| Standard | The processor is honest but could be breached | None; this is the default |
| Custom code | The processor needs its own logic in the VM | Reproducible builds, review of each version, output size cap |
| Untrusted processor | The processor itself may attack the VM | Host independent of the processor, a higher node threshold, and multi-party computation where practical |

A one-off check on stable data, such as proof of age, does not need TBDL. A digital credential that reveals only that fact is simpler.

## Keeping identity apart

The goal is that nobody holds enough to tie data to a person. A business that knows an address should not know whose it is; a business that knows a name should not know where that person lives or when they were born. Combining data is what turns a leak into harm, so TBDL limits combinations, not only access.

Every field a lease lends MUST be declared with one class:

| Class | What it is | Examples |
| --- | --- | --- |
| Identifier | Says who the person is | Name, email, phone, passport or licence number, account number |
| Locator | Says where the person is; a kind of attribute | Address, postcode, precise location |
| Attribute | Anything else about the person | Date of birth, an ID document’s expiry date, income |
| Episodic reference | Made fresh for one transaction and meaningless outside it | Tracking number, delivery code, order reference |

Rules:

1. **Nothing leaves joined.** Plaintext that leaves a VM, sent by an act or handed over by a release, MUST NOT carry an identifier together with an attribute or locator.
2. **No lease holds who and where.** A lease MUST NOT lend an identifier and a locator, in the same batch or in different batches. Where the work needs both, the wallet splits it into parallel leases. Where a party only needs to recognise the person or the job, the wallet MUST substitute an episodic reference, as a delivery code replaces the name at the door.
3. **Credentials stay sealed.** A batch that holds an identifier together with attributes, such as an identity document signed by its issuer, is a credential. Only checks and bands MAY read it, so only yes or no, or one label from a fixed list, comes out. It MUST NOT be lent with a locator, and it MUST NOT be merged with data from another source except by such a check.
4. **No stable links.** Each lease SHOULD use a fresh owner key, and parties receive only episodic references for one another’s records. Two parties can then join their records only by colluding, and only for that one transaction.
5. **Watch combinations.** Attributes that single a person out without any identifier, such as a full date of birth with a postcode, SHOULD NOT go to one party. Use a band or a check instead. This cannot always be checked mechanically, so wallets SHOULD warn about it.

Wallets and nodes MUST check rules 1 to 3 against the declared classes, and MUST refuse a lease that declares a well-known field, such as a name, email, passport number or address, in a weaker class. The gatekeeper MUST refuse data that does not match the declared fields. Appendix C shows the usual splits.

Limits: the person who opens the door is seen by the driver; a business and an onward party who collude can join one transaction through its episodic reference; and a class is only as good as the wallet that declares it.

## Security considerations

Copied files are the best-defended case. Live access during the lease is the main residual risk.

| Attack | Defence | What remains |
| --- | --- | --- |
| Files, backups and key store stolen | Only sealed data is stored; the business holds no usable key | Any field the lease released in raw form |
| Stolen keys used on the thief’s own hardware | The thief’s VM lacks the VM key, and nodes refuse VMs not named in the lease | A thief who can enrol a new VM |
| Intruder or rogue employee with live access | Fixed operations, budget and revocation | Approved operations until noticed |
| Nodes breached after expiry | Shares erased at `not_after` | Backups, or nodes that did not erase |
| Two nodes breached before expiry | Independent operators | Data opens only if the VM key is also stolen |
| Replaying an old approval | A fresh nonce from every node | None beyond nonce failure |
| Pausing the VM past expiry | Small grants and an in-flight limit | Grants already approved can finish late |
| Moving a node’s clock | At least t clocks must be in the window; nodes SHOULD use several authenticated sources | An attack on a time source shared by t nodes |
| Vulnerable but correctly signed code | Revocation list checked at each grant | The time before a flaw is found |
| Recipient breached | Onward parties hold their own lease; no lease or output joins an identifier to an attribute; deliveries are padded | Whatever the recipient keeps, such as a printed label, which carries an address but no identity |
| Two parties collude | Separate leases, fresh owner keys, episodic references only | They can join the records of one transaction through its episodic reference |
| Checks across several leases | One test per field within a lease | Several leases with different thresholds still narrow a value; nodes could keep a per-owner count, at a privacy cost |
| Guessing the input to a check | Each try spends one grant; the input is bound into the Evidence | Up to the budget’s worth of guesses, or more within the overspend bound below |
| Ciphertext kept for future attacks | 256-bit symmetric keys and Shamir shares | Recorded key exchanges, unless post-quantum key exchange is used |
| Website hacked to swap the enrolment key | The key must match a source the website cannot change (Appendix A: the DNSSEC record) | A thief who controls that source and is not noticed during the waiting period |
| Checkout page hacked to copy what customers type | A wallet outside the page seals the data first | Customers without a wallet are exposed as they type |

Enrolling a VM MUST require a key that is kept offline and separate from the processor’s request-signing key. Otherwise a thief with the key store could enrol their own hardware.

### Counting without consensus

Nodes keep separate counters, so the processor can overspend by sending different grants to different groups of nodes. If each node allows C grants and f nodes are corrupt, the total is at most:

```latex
G_{max} = C \cdot \frac{n-f}{t-f}, \qquad f < t
```

With n = 3 and t = 2, that is 1.5 C with honest nodes and 2 C with one corrupt node. Owners MUST either set C to allow for this or require nodes to agree on a shared count.

## Privacy considerations

- **Metadata:** nodes see who is lending to whom, for what purpose and how often. Leases SHOULD use pseudonymous dataset names.
- **Small groups:** aggregate results MUST meet the minimum group size, and differential privacy SHOULD be considered.
- **Accountability:** receipts SHOULD record which query ran and when, but MUST NOT contain personal data.
- **Law:** a valid lease shows what was agreed. It does not show that consent or another legal basis exists.

# Part 2: Appendices

## Appendix A. Enrolment by DNSSEC

This profile meets the Enrolment requirements. A business publishes its enrolment key in two places that must agree, so changing its website alone achieves nothing. No new root authority is needed, because DNSSEC records are already signed in a chain from the DNS root.

| Where | What it holds |
| --- | --- |
| DNSSEC-signed record at `_tbdl.<domain>` | A hash of the enrolment key |
| Well-known file on the business’s website | The full key, enrolled VMs, their proofs, any signed key change, the approved gatekeeper builds and the revoked builds, both lists signed by the enrolment key |
| Public log kept by each key node | Every key seen for each domain, in an append-only hash chain |

Requirements:

- Nodes MUST look up both places themselves, check the DNSSEC signatures and refuse any lease that uses a different key.
- A wallet SHOULD validate DNSSEC on the customer’s device, which [RFC 6698](https://www.rfc-editor.org/rfc/rfc6698.txt) recommends for similar key records. A web page cannot do this, so it MUST require at least t nodes to agree.
- Nodes SHOULD compare their logs, so that a false answer shown to one node is noticed.

| Change | Rule |
| --- | --- |
| Signed by the old key | Takes effect immediately |
| Not signed, such as a lost key | Raises an alert and waits 72 hours; the old key stays valid meanwhile |
| Withdrawn before the wait ends | Cancelled |
| Old key revoked as stolen | No new leases until a new key has completed the wait |

Where a domain does not use DNSSEC, nodes MAY compare lookups from different networks and apply the waiting period to the first key as well. This is weaker, and the lease MUST record that it was used. An industry body or regulator MAY also sign the key in sectors where the legal identity of the business matters.

## Appendix B. Platform notes

| Topic | AWS Nitro Enclaves | AMD SEV-SNP | Intel TDX |
| --- | --- | --- | --- |
| Evidence freshness | Verifiers refuse Evidence older than 5 minutes, so the VM attests on request | Not checked in this draft | Not checked in this draft |
| Report data limit | 512 bytes, the stricter of the values AWS documents; TBDL puts a hash there | Not checked in this draft | Not checked in this draft |
| Saving the VM key across a restart | No suitable key: a restarted enclave loses every lease made to it (see Open issues) | A guest can [request a derived key](https://dri.freedesktop.org/docs/drm/virt/coco/sev-guest.html) | Still to be confirmed |

In the terms of [RFC 9334](https://www.rfc-editor.org/rfc/rfc9334.html), the VM is the Attester and each node acts as both Verifier and Relying Party. Nonces are used because, as that RFC notes, many trusted environments have no internal clock they can rely on.

## Appendix C. Worked example: a shop and a courier

A customer buys from an online shop, which posts the parcel by courier and emails the customer. The wallet signs two leases at checkout.

| Need | Kind | What the VM does | What the business sees |
| --- | --- | --- | --- |
| Deliver a parcel | Act | The courier’s VM, under the courier’s lease, prints a label for its driver: the address and a tracking reference, not the name | A tracking number |
| Confirm the parcel reaches the right person | Check with input | The driver types the delivery code the person gives; the courier’s VM compares it with the code in its lease | Yes or no |
| Contact the customer | Act | Sends the message to the named mailer | Delivery status |
| Check age or income | Check | Runs the check against a threshold fixed in the lease | Yes or no |
| Place a value in a range | Band | Picks one label from a list fixed in the lease | One label, such as “25–64” |
| Staff must read a document | Release | Displays it without a download | The document, which can still be photographed |
| Anything else | Release | Releases a listed field | The raw value, with no further control |

The rules in Keeping identity apart decide how the data is split between leases:

| Need | Split into | What each party can tie together |
| --- | --- | --- |
| Deliver a parcel and email the buyer | Shop: name, email. Courier: address, delivery code | Shop: a name to an email. Courier: an address to a code. Neither: a name to an address |
| Check age for a restricted product | Shop: the ID credential, read only by checks | Yes or no for “over 18”, “ID not expired”, “name matches” |
| Verify a passport for an account | The passport as a credential in its own lease, read only by checks | That the document is valid and belongs to the account holder, never the number with a place |
| Confirm the person at the door | An episodic delivery code in the courier’s lease | Whether the code matches |

The shop’s lease holds the name and email; the courier’s lease holds the address and a delivery code the wallet makes, and no identifier at all. The shop stores the courier’s envelope unopened and forwards it when the order ships. The courier’s VM prints the label and returns a tracking number to the shop. In a test build each extra lease added about 1.8 seconds to checkout over the internet.

## Appendix D. Compliance evidence

TBDL can give a business evidence that supports its privacy obligations, but it does not discharge them. This section covers Australia only, is not legal advice, and needs review by a privacy lawyer.

| Obligation | How TBDL could help | Limit |
| --- | --- | --- |
| Destroy or de-identify data that is no longer needed ([APP 11.2](https://www.oaic.gov.au/privacy/australian-privacy-principles/australian-privacy-principles-guidelines/chapter-11-app-11-security-of-personal-information)) | Expiry removes the keys on a set date, and nodes sign a statement | Whether losing the keys counts as destruction is untested here; delete the ciphertext too |
| Assess whether a breach is likely to cause serious harm ([notifiable data breaches scheme](https://www.oaic.gov.au/privacy/privacy-guidance-for-organisations-and-government-agencies/preventing-preparing-for-and-responding-to-data-breaches/data-breach-preparation-and-response/part-4-notifiable-data-breach-ndb-scheme)) | Strong encryption is a factor, and a thief lacks the keys | Each breach still has to be assessed |
| Keep access records | Nodes hold an independent count of grants | Node statements are claims, not proof |

Two cautions apply:

- **The business still holds the data.** The regulator’s guidance treats control of a record as holding it, even when it is stored elsewhere. Hosting a VM that can use the data probably meets that test during the lease.
- **Some records must be kept.** Where a law requires retention, the lease MUST NOT end before that period, or the required record must be kept separately.

## Appendix E. Related work and alternatives

The core idea is not new. TEEKAP already combines threshold key shares, attested environments and shares that are discarded on expiry. TBDL’s case rests on specifying an interoperable protocol and closing specific gaps, not on a new mechanism.

| Work | What it already does | What TBDL adds or changes |
| --- | --- | --- |
| [TEEKAP](https://ar5iv.labs.arxiv.org/html/1911.09305), 2019 | A committee holds key shares, checks policy and discards shares on expiry | A clock-based window, a wire-level lease, a negotiated secret and output rules; nodes need not run in enclaves |
| [D-GATE](https://arxiv.org/pdf/2311.12647), 2023 | Attested time and location limits, using a mesh of external clocks | Key release itself depends on the clock check |
| [Styx](https://arxiv.org/html/2604.04082v1), 2026 | Policies travel with data; untrusted code runs in WebAssembly; derived data is checked | Time expiry and threshold key holders |
| [RFC 9334](https://www.rfc-editor.org/rfc/rfc9334.html) (RATS) | Roles and freshness models for attestation | Used as is |
| [RFC 10049](https://www.rfc-editor.org/rfc/rfc10049.html) (Roughtime), 2026 | Signed, nonce-bound time checked across several servers; Experimental status | An optional way for nodes to check their clocks |

A first search found IETF drafts on attestation formats and attested TLS, but no draft for time-bound data leases. That search was brief, so a fuller review of standards and patents is needed before any novelty claim.

| Alternative | Why it was rejected as the default |
| --- | --- |
| Key derived from a timestamp | The timestamp can be saved and replayed |
| Time-lock encryption or beacons | They prove “not before”, never “not after” |
| Expiry check inside the envelope only | A hostile host can skip or patch the check |
| Releasing keys to the business’s own software | Decrypted data would spread into logs, exports and backups |
| One key broker | A single clock, operator and point of failure |
| One long-lived threshold key for all leases | Compromise at any later date would open every past lease |
| Multi-party computation | Suits simple questions, but not sending data to a courier; kept for untrusted processors |
| Homomorphic encryption | Too slow and restrictive for general operations |
| Mandatory independent host | Unnecessary cost when the processor is honest; kept for untrusted processors |
| Open network of staked nodes | Harder to detect collusion and hold operators accountable |
| Mixing the VM’s identity or signature into the key | Both are public, so a thief can supply them; only a secret held inside the VM helps |
| Backing up the VM key with the business | It would recreate the key store that the design makes worthless |

## Appendix F. Proof of concept

A test build ran the protocol on AWS Nitro Enclaves in `ap-southeast-2`, with real DNSSEC for the business’s domain, two key nodes on separate machines reached over the internet, and a checkout page that seals data in the browser. Every test that needs a real enclave passed with the enclave out of debug mode and its measurement matched against a local build.

- **Breach during the lease:** root on the server searched 3.55 GB of files, logs, process environments and a capture of all traffic. No name, street or email appeared.
- **Attacks refused:** a debug-mode enclave, a one-line change to the gatekeeper, a replayed request, the shop’s files plus two nodes’ shares without the VM key, and eleven lies by the relay.
- **Operations:** the shop got yes or no for age, ID expiry and name checks; changed thresholds, misstated operations, home-made IDs and two tests of one field were refused.
- **Parallel leases:** one checkout signed a lease with the shop and one with the courier, each with its own enclave on the same server. The courier’s label carried the address and no name, the door check returned yes or no, and “Stop access now” ended both. The current build, rerun on the same server, gives the courier only the address and a delivery code, and the wallet and nodes enforce the identity rules.
- **Timing:** a ship operation took a median 360 ms on the server, with two of three nodes over the internet. Checkout, which signs both leases, took a median 2.5 s.
- **Known limits:** the shop’s files, two nodes and the VM key together open the data; two slow clocks allow use after expiry; an unsigned key change is accepted if nobody acts on the alert during the wait; several leases can narrow a value.

Simulated in the test: sharing the VM key between VMs, recovery after a restart, an independent operator for every node, and comparing node logs. The code has had no security review.

## Open issues

- [ ] **Customer friction:** how can lending data be as easy as filling in a form?
- [ ] **Node operators:** who may run them, who accredits them, and who pays? Proposed: an accredited pool.
- [ ] **VM enrolment:** how strong is the fallback for domains without DNSSEC, and how many businesses would need it?
- [ ] **Operations:** who writes and approves the standard set?
- [ ] **Onward parties not known at checkout:** parallel leases need the courier named, or a short signed list. Is bounded delegation needed for the rest?
- [ ] **VM key across restarts:** an enclave restart loses every lease made to it, and onward parties may hold leases for days. Options: key sharing between enrolled VMs, the key nodes holding shares of the VM key, or a cloud key service bound to the attestation.
- [ ] **The owner’s view of their leases:** a person needs one place to see every lease they have signed, with whom, for what and until when, which grants ran, and a way to stop each one. Who keeps that list, and how does it stay private from the nodes and businesses?
- [ ] **Legal review:** does erasing the keys satisfy APP 11.2, and what must be retained?
- [ ] **Budget:** are separate counters enough, or is a shared count needed?
- [ ] **Post-quantum:** which hybrid key exchange should be mandatory?
- [ ] **Encoding for a standards track:** canonical JSON matches the test build; would CBOR with COSE signatures suit a standards body better?
- [ ] **Venue:** IETF, another standards body, or an industry specification?

## Changes

| Version | Area | Change | Why |
| --- | --- | --- | --- |
| v0.3 | Structure | Protocol in Part 1; DNSSEC enrolment, platform notes, a worked example, compliance, related work and the test build moved to appendices; a summary at the start | Easier to read; the protocol is unchanged |
| v0.3 | Enrolment | Requirements stated for any source the business’s servers cannot forge; DNSSEC is one profile (Appendix A) | Separates the rule from one way of meeting it |
| v0.3 | Encoding | Canonical JSON only, as the test build signs it; CBOR with COSE moved to Open issues | One encoding, matching the code |
| v0.3 | Key schedule | HPKE for sealing shares, and `share_root` as a hash of the commitment table, as built | The text described less than the code does |
| v0.2 | Onward parties | Parallel, pre-signed leases | Couriers held plaintext outside any lease |
| v0.2 | Identity | Field classes; no lease or output joins who to where or what; credentials read only by checks; episodic references | Combining data is what makes a leak harmful |
| v0.2 | Operations | Kinds, fields read, one test per field, typed outputs, input for checks | Several checks, or a mislabelled output, could reveal a value; a door check needs input |
| v0.2 | Grants | “Done” token, nonce release, malformed reply counts as refusal | Found in the test build |
| v0.2 | Enrolment key | Signed approved and revoked build lists in the well-known file | A modified gatekeeper could name its own hash |
| v0.2 | VM key | Fresh attestation on request | Nitro Evidence expires after 5 minutes |
| v0.2 | Encoding | Canonical JSON rules where JSON is signed | Signatures broke between Python and JavaScript |

## References

Opened while preparing this draft:

- [RFC 9180: Hybrid Public Key Encryption](https://www.rfc-editor.org/rfc/rfc9180.html)
- [RFC 9334: Remote Attestation Procedures Architecture](https://www.rfc-editor.org/rfc/rfc9334.html)
- [RFC 10049: Roughtime](https://www.rfc-editor.org/rfc/rfc10049.html)
- [Self-Expiring Data Capsule using Trusted Execution Environment (TEEKAP)](https://ar5iv.labs.arxiv.org/html/1911.09305)
- [D-GATE: Decentralized Geolocation and Time Enforcement for Usage Control](https://arxiv.org/pdf/2311.12647)
- [Styx: Collaborative and Private Data Processing With TEE-Enforced Sticky Policy](https://arxiv.org/html/2604.04082v1)
- [TEE.fail](https://tee.fail/)
- [OAIC: APP Guidelines, Chapter 11](https://www.oaic.gov.au/privacy/australian-privacy-principles/australian-privacy-principles-guidelines/chapter-11-app-11-security-of-personal-information)
- [OAIC: Notifiable Data Breach scheme, Part 4](https://www.oaic.gov.au/privacy/privacy-guidance-for-organisations-and-government-agencies/preventing-preparing-for-and-responding-to-data-breaches/data-breach-preparation-and-response/part-4-notifiable-data-breach-ndb-scheme)
- [Linux kernel: SEV guest API](https://dri.freedesktop.org/docs/drm/virt/coco/sev-guest.html)
- [RFC 6698: DNS-Based Authentication of Named Entities (DANE)](https://www.rfc-editor.org/rfc/rfc6698.txt)

Named but not checked for this draft: RFC 2119 and RFC 8174 (requirement words), RFC 5869 (HKDF), RFC 8949 (CBOR) and RFC 9052 (COSE), and Shamir’s secret sharing.
