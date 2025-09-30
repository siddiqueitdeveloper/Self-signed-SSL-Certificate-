# generate_selfsigned_ip_cert.py
import os
import ipaddress
import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

# -------- CONFIGURE THESE VALUES ----------
IP_STR = "124.29.223.27"       # <- your public static IP (from your nmap file)
OUT_DIR = r"C:\xampp\apache\conf\ssl"  # directory to write cert/key (create if missing)
KEY_FILENAME = "server.key"
CERT_FILENAME = "server.crt"
PFX_FILENAME = "server.pfx"    # optional PKCS#12 file (Windows import)
PFX_PASSWORD = b"changeit"    # pick a password (bytes) or set to None for no password
VALID_DAYS = 365
# -----------------------------------------

os.makedirs(OUT_DIR, exist_ok=True)
key_path = os.path.join(OUT_DIR, KEY_FILENAME)
cert_path = os.path.join(OUT_DIR, CERT_FILENAME)
pfx_path = os.path.join(OUT_DIR, PFX_FILENAME)

# Generate RSA private key
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

# Subject / Issuer (self-signed)
subject = issuer = x509.Name([
    x509.NameAttribute(NameOID.COMMON_NAME, IP_STR),
])

# SubjectAltName with IP (important!)
san = x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address(IP_STR))])

# Build certificate
cert = (
    x509.CertificateBuilder()
    .subject_name(subject)
    .issuer_name(issuer)
    .public_key(key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(datetime.datetime.utcnow() - datetime.timedelta(minutes=5))
    .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=VALID_DAYS))
    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    .add_extension(san, critical=False)
    .sign(private_key=key, algorithm=hashes.SHA256())
)

# Write private key (PEM)
with open(key_path, "wb") as f:
    f.write(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
print(f"Private key written to: {key_path}")

# Write certificate (PEM)
with open(cert_path, "wb") as f:
    f.write(cert.public_bytes(serialization.Encoding.PEM))
print(f"Certificate written to: {cert_path}")

# Optionally create a PKCS#12 (.pfx) with private key + cert for Windows import
try:
    from cryptography.hazmat.primitives.serialization import pkcs12
    pfx = pkcs12.serialize_key_and_certificates(
        name=b"server",
        key=key,
        cert=cert,
        cas=None,
        encryption_algorithm=serialization.BestAvailableEncryption(PFX_PASSWORD) if PFX_PASSWORD else serialization.NoEncryption()
    )
    with open(pfx_path, "wb") as f:
        f.write(pfx)
    print(f"PFX (PKCS#12) written to: {pfx_path} (password: {PFX_PASSWORD.decode() if PFX_PASSWORD else '<none>'})")
except Exception as e:
    print("PKCS#12 not created (cryptography version may not support). Error:", e)
    print("You still have PEM key and cert.")
