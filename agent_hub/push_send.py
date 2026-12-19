"""Web Push sender, run ONLY by the push venv (~/Services/agent-hub-push/venv, which has pywebpush).
The hub itself stays stdlib: it calls this as a subprocess.

  python push_send.py genkeys            -> {"public": <b64url raw P-256 point>, "private_pem": ...}
  python push_send.py send  < job.json   -> {"sent": n, "gone": [endpoint, ...]}
     job = {"private_pem", "subject", "subs": [subscription json], "payload": {...}, "ttl": s}
"""
import base64
import json
import sys


def genkeys() -> dict:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    raw = key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode()
    return {"public": base64.urlsafe_b64encode(raw).rstrip(b"=").decode(), "private_pem": pem}


def send(job: dict) -> dict:
    from py_vapid import Vapid
    from pywebpush import WebPushException, webpush
    vapid = Vapid.from_pem(job["private_pem"].encode())
    data = json.dumps(job["payload"], ensure_ascii=False)
    sent, gone, errors = 0, [], []
    for sub in job.get("subs") or []:
        try:
            webpush(subscription_info=sub, data=data, vapid_private_key=vapid,
                    vapid_claims={"sub": job.get("subject") or "https://hub.example.com"},
                    ttl=int(job.get("ttl", 600)), timeout=10)
            sent += 1
        except WebPushException as exc:
            code = getattr(getattr(exc, "response", None), "status_code", 0)
            if code in (404, 410):
                gone.append(sub.get("endpoint"))
            else:
                errors.append(f"{code or ''} {str(exc)[:160]}")
        except Exception as exc:  # noqa: BLE001
            errors.append(str(exc)[:160])
    return {"sent": sent, "gone": gone, "errors": errors}


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "genkeys":
        print(json.dumps(genkeys()))
    elif mode == "send":
        print(json.dumps(send(json.loads(sys.stdin.read()))))
    else:
        sys.exit("usage: push_send.py genkeys|send")
