"""The PAWS software authenticator and the PasskeyBank RP were written
independently; each validates the other. Each Mutation must fail at exactly
the WebAuthn verification step it targets."""
import pytest

from passkeybank.webauthn_rp import RPConfig, VerificationError, verify_assertion, verify_registration
from paws.authenticator.soft import BE, BS, UP, Mutation, SoftwareAuthenticator

ORIGIN = "http://localhost:8080"
CFG = RPConfig("localhost", "Test", (ORIGIN,))
CREATE = {"publicKey": {"challenge": "Y2hhbGxlbmdlLWNyZWF0ZQ", "rp": {"id": "localhost"},
                        "user": {"id": "dXNlcg", "name": "u"},
                        "pubKeyCredParams": [{"type": "public-key", "alg": -7}]}}
GET = {"publicKey": {"challenge": "Y2hhbGxlbmdlLWdldA", "rpId": "localhost"}}


def register(mutation=Mutation(), flags=frozenset()):
    auth = SoftwareAuthenticator(ORIGIN, "localhost")
    payload, cred = auth.make_credential(CREATE, "alice", mutation=mutation)
    return auth, cred, verify_registration(CFG, flags, payload, "Y2hhbGxlbmdlLWNyZWF0ZQ")


def test_conforming_registration_and_assertion_verify():
    auth, cred, reg = register()
    assert reg.credential_id == cred.id and reg.alg == -7
    count, cd = verify_assertion(CFG, frozenset(), auth.get_assertion(GET, cred),
                                 "Y2hhbGxlbmdlLWdldA", reg.cose_key_bytes, 0)
    assert count == 0 and cd["type"] == "webauthn.get"


@pytest.mark.parametrize("mutation,step", [
    (Mutation(origin="https://evil.example"), "origin"),
    (Mutation(rp_id="evil.example"), "rpIdHash"),
    (Mutation(flags=UP | BE | BS), "flags"),
    (Mutation(ceremony_type="webauthn.get"), "type"),
    (Mutation(challenge="b3RoZXI"), "challenge"),
])
def test_registration_mutations_rejected(mutation, step):
    with pytest.raises(VerificationError) as e:
        register(mutation)
    assert e.value.step == step


@pytest.mark.parametrize("mutation,step", [
    (Mutation(corrupt_signature=True), "signature"),
    (Mutation(ceremony_type="webauthn.create"), "type"),
    (Mutation(origin="https://evil.example"), "origin"),
    (Mutation(flags=UP | BE | BS), "flags"),
    (Mutation(rp_id="evil.example"), "rpIdHash"),
])
def test_assertion_mutations_rejected(mutation, step):
    auth, cred, reg = register()
    with pytest.raises(VerificationError) as e:
        verify_assertion(CFG, frozenset(), auth.get_assertion(GET, cred, mutation=mutation),
                         "Y2hhbGxlbmdlLWdldA", reg.cose_key_bytes, 0)
    assert e.value.step == step


def test_flag_disables_exactly_one_step():
    auth, cred, reg = register()
    bad = auth.get_assertion(GET, cred, mutation=Mutation(corrupt_signature=True))
    verify_assertion(CFG, frozenset({"PK-07"}), bad, "Y2hhbGxlbmdlLWdldA", reg.cose_key_bytes, 0)


def test_counter_increment_mode_detects_clone():
    auth, cred, reg = register()
    auth.counter_mode = "increment"
    a1 = auth.get_assertion(GET, cred)
    count, _ = verify_assertion(CFG, frozenset(), a1, "Y2hhbGxlbmdlLWdldA", reg.cose_key_bytes, 0)
    with pytest.raises(VerificationError) as e:
        verify_assertion(CFG, frozenset(), a1, "Y2hhbGxlbmdlLWdldA", reg.cose_key_bytes, count)
    assert e.value.step == "signCount"
