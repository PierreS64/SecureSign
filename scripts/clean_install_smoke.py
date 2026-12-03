"""Install the release wheel in a disposable venv and exercise its CLI."""

import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory


SMOKE = r'''
import contextlib
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from secrets import token_urlsafe
import subprocess
import sys

from pyhanko.pdf_utils.generic import (ArrayObject, DictionaryObject,
                                       NumberObject, StreamObject, pdf_name)
from pyhanko.pdf_utils.writer import PdfFileWriter

import securesign
from securesign import cli

scratch = Path(__file__).resolve().parent
venv = Path(sys.executable).resolve().parent
command = venv / "securesign.exe"
assert "site-packages" in str(Path(securesign.__file__).resolve())
help_result = subprocess.run([command, "--help"], cwd=scratch, capture_output=True, text=True)
assert help_result.returncode == 0 and "verify" in help_result.stdout

root_password, signer_password = token_urlsafe(32), token_urlsafe(32)
passwords = iter([root_password, root_password, signer_password, signer_password])
cli.getpass = lambda _: next(passwords)
pki = scratch / "pki"
with contextlib.redirect_stdout(StringIO()):
    assert cli.main(["pki", "init", "--output-dir", str(pki)]) == 0
details_output = StringIO()
with contextlib.redirect_stdout(details_output):
    assert cli.main(["cert", "inspect", str(pki / "signer-cert.pem")]) == 0
details = json.loads(details_output.getvalue())
assert details["rsa_key_size"] == 2048

unsigned = scratch / "unsigned.pdf"
writer = PdfFileWriter()
content = writer.add_object(StreamObject(stream_data=b"BT (Synthetic release smoke) Tj ET"))
writer.insert_page(DictionaryObject({
    pdf_name("/Type"): pdf_name("/Page"),
    pdf_name("/MediaBox"): ArrayObject([NumberObject(0), NumberObject(0),
                                       NumberObject(300), NumberObject(400)]),
    pdf_name("/Resources"): DictionaryObject(),
    pdf_name("/Contents"): content,
}))
with unsigned.open("wb") as stream:
    writer.write(stream)
original_hash = sha256(unsigned.read_bytes()).hexdigest()
cli.getpass = lambda _: signer_password
signed = scratch / "signed.pdf"
with contextlib.redirect_stdout(StringIO()):
    assert cli.main(["sign", "--input", str(unsigned), "--output", str(signed),
                     "--key", str(pki / "signer-key.pem"),
                     "--cert", str(pki / "signer-cert.pem"),
                     "--chain", str(pki / "root-cert.pem")]) == 0
assert sha256(unsigned.read_bytes()).hexdigest() == original_hash

def verify(path):
    result = subprocess.run([command, "verify", "--input", str(path),
                             "--trust-root", str(pki / "root-cert.pem")],
                            cwd=scratch, capture_output=True, text=True)
    return result.returncode, json.loads(result.stdout)

accepted_exit, accepted = verify(signed)
unsigned_exit, rejected = verify(unsigned)
assert accepted_exit == 0 and accepted["overall_verdict"] == "ACCEPTED"
assert unsigned_exit == 3 and rejected["overall_verdict"] == "UNSIGNED"
print(json.dumps({"package_file": str(Path(securesign.__file__).resolve()),
                  "cli_help_exit": help_result.returncode,
                  "cert_rsa_bits": details["rsa_key_size"],
                  "sign_exit": 0, "verify_exit": accepted_exit,
                  "verify_verdict": accepted["overall_verdict"],
                  "unsigned_exit": unsigned_exit,
                  "unsigned_verdict": rejected["overall_verdict"]}))
'''


def main() -> None:
    wheel = next((Path(__file__).resolve().parents[1] / "dist").glob("securesign_lab-1.0.0-*.whl"))
    with TemporaryDirectory(prefix="securesign-release-") as temporary:
        scratch = Path(temporary)
        venv = scratch / "venv"
        subprocess.run([sys._base_executable, "-m", "venv", str(venv)], check=True)
        python = venv / "Scripts" / "python.exe"
        subprocess.run([python, "-m", "pip", "install", str(wheel)], check=True)
        subprocess.run([python, "-m", "pip", "check"], check=True)
        smoke = scratch / "smoke.py"
        smoke.write_text(SMOKE, encoding="utf-8")
        subprocess.run([python, str(smoke)], cwd=scratch, check=True)


if __name__ == "__main__":
    main()
