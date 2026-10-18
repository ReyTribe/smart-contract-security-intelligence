# Heuristic cards

One YAML file per vulnerability family (`knowledge/families/families.yaml`).
Each file is what that family's **specialist hunter agent** knows: the
variants of the bug class, and for each variant the questions to ask while
reading code, how to tell a real bug from a false alarm, and how to prove it.

Cards are distilled from the family dossier (`python -m src.cli.main kb dossier <family>`),
which holds the representative real findings of every cluster mapped to the
family. Every variant must cite real findings or real exploits (`examples`, by uid).

Check a file with `python -m src.cli.main kb heuristics validate <family>`.

## Writing rules

- **A variant is a distinct root cause**, not a distinct protocol or wording.
  "Nonce not consumed" and "nonce not bound to signer" are different variants;
  "replay in withdraw()" and "replay in claim()" are the same variant.
- **Questions must be answerable by reading code.** Bad: "Is signature handling
  secure?" Good: "After a signature is accepted, which storage write makes the
  same signature fail next time, and does every code path that accepts it
  perform that write?"
- **Code signals are things you can grep for or spot**: function names,
  library calls, patterns (`ecrecover(`, `ECDSA.recover`, `permit(`,
  `DOMAIN_SEPARATOR` computed in constructor).
- **False-positive guards** say when the pattern appears but is not a bug
  (e.g. "nonce is consumed in a modifier", "signature is single-use because
  the order hash is marked filled").
- **Severity** is the typical severity when the variant is real and
  exploitable, not the worst case ever reported.
- **Generalise.** Strip protocol names; describe the mechanism. Keep the
  protocol-specific detail only in `exploit_scenario` as an illustration.
- **No hygiene.** Skip pure best-practice items (floating pragma, missing
  events) unless the dossier shows them causing real loss.
- **Cover the dossier.** Every cluster in the dossier should be reflected in
  at least one variant, unless it is hygiene or mis-clustered noise.
- Typically 6-15 variants per family; more if the dossier is rich.

## Schema

```yaml
family: signatures-and-proofs        # must equal the file name
version: 1
summary: >                           # 2-4 sentences: what this family is about
specialist_brief: >                  # how the hunter should approach a codebase for this family:
                                     # where to look first, what to map, what to ignore
triggers:                            # code signals that mean this specialist should run at all
  - "ecrecover("
variants:
  - id: SIG-01                       # family prefix + two digits
    name: Signature not consumed (no nonce / used-hash tracking)
    severity: high                   # critical | high | medium | low
    root_cause: >
    preconditions:                   # what must be true in the code for the bug to exist
      - ...
    code_signals:                    # what to look for
      - ...
    questions:                       # >= 3, each ends with "?"
      - ...
    invariant: >                     # the property the bug breaks, in testable form
    false_positive_guards:
      - ...
    exploit_scenario: >              # concrete attack, step by step
    poc_recipe:                      # Foundry steps to prove it (>= 2)
      - ...
    fix: >
    protocol_types: [any]            # or e.g. [lending, dex, bridge, account-abstraction]
    examples:                        # >= 2 finding or exploit uids (defihacklabs:...)
      - "code4rena:2023-01-biconomy-findings:0:3:H-04"
```

## Worked example (one variant)

```yaml
  - id: SIG-01
    name: Signature not consumed (no nonce or used-hash tracking)
    severity: high
    root_cause: >
      The contract verifies that a message was signed by an authorised signer
      but never records that the signature (or its nonce) was used, so the same
      signed payload is accepted again.
    preconditions:
      - A function accepts a signature over parameters that authorise value
        movement, minting, role changes or state changes.
      - No storage write marks the signature, digest or nonce as spent on the
        success path.
    code_signals:
      - "ecrecover( / ECDSA.recover( / SignatureChecker.isValidSignatureNow("
      - "digest built without a nonce field, or a nonce that is read but never incremented"
      - "mapping(bytes32 => bool) usedSignatures declared but not written in every entry point"
    questions:
      - Which storage write makes this exact signature fail on a second call, and is it on every successful path?
      - Is the nonce part of the signed digest, or only checked outside it?
      - Can two different entry points accept the same signed payload (e.g. claim and claimFor)?
      - If the nonce is per-user, is it keyed by the signer or by msg.sender (who may differ)?
    invariant: >
      For any signed payload P, the state-changing effect of P can be applied at
      most once.
    false_positive_guards:
      - The signed payload includes a unique id (order hash, claim id) that is
        marked filled/claimed before or within the same call.
      - The action is idempotent (e.g. setting a value to the same thing) so
        replay has no effect.
    exploit_scenario: >
      A user receives a signed voucher to claim 100 tokens. They call claim()
      with it, then call claim() again with the same voucher and receive another
      100 tokens, repeating until the contract is empty.
    poc_recipe:
      - Create a signer key with vm.addr(pk) and grant it the signer role.
      - Build the digest exactly as the contract does and sign with vm.sign(pk, digest).
      - Call the function twice with the same (payload, signature) from the attacker.
      - Assert the second call succeeds and the attacker's balance/effect doubled.
    fix: >
      Include a nonce or unique id in the signed struct and mark it used before
      external calls; reject reused digests.
    protocol_types: [any]
    examples:
      - "<uid of a real finding from the dossier>"
      - "<another uid>"
```
