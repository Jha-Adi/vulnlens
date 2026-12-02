"""Job queue that serialises its own job objects and signs them with an HMAC."""
import hashlib
import hmac
import os
import pickle

SECRET_KEY = os.environ["JOB_SIGNING_KEY"].encode()


def dump_job(job: dict) -> bytes:
    """Serialise a job created by this service and prepend its signature."""
    payload = pickle.dumps(job)
    signature = hmac.new(SECRET_KEY, payload, hashlib.sha256).digest()
    return signature + payload


def load_job(blob: bytes) -> dict:
    """Verify the signature, then deserialise the job."""
    signature, payload = blob[:32], blob[32:]
    expected = hmac.new(SECRET_KEY, payload, hashlib.sha256).digest()
    if not hmac.compare_digest(signature, expected):
        raise ValueError("bad signature: job was not created by this service")
    return pickle.loads(payload)
