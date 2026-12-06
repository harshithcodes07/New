import io
import re

from flask import Flask, render_template, request, send_file

from crypto_utils import DecryptError, decrypt, encrypt

MAX_FILE = 5 * 1024 * 1024

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_FILE + 64 * 1024  # room for form fields and header


def safe_name(name):
    name = re.split(r"[\\/]", name or "")[-1]
    name = "".join(c for c in name if c.isprintable() and c not in '<>:"|?*').strip(". ")
    return name[-150:] or "file"


def page(error=None, status=200):
    return render_template("index.html", error=error), status


def read_form():
    upload = request.files.get("file")
    password = request.form.get("password", "")
    if not upload or not upload.filename:
        raise ValueError("Choose a file.")
    if not 8 <= len(password) <= 128:
        raise ValueError("Password must be 8 to 128 characters.")
    return upload.read(), upload.filename, password


def download(data, name):
    return send_file(
        io.BytesIO(data), as_attachment=True, download_name=name,
        mimetype="application/octet-stream",
    )


@app.get("/")
def index():
    return page()


@app.post("/encrypt")
def encrypt_file():
    try:
        data, filename, password = read_form()
        if password != request.form.get("confirm", ""):
            raise ValueError("The passwords do not match.")
        if len(data) > MAX_FILE:
            raise ValueError("File is larger than 5 MB.")
    except ValueError as error:
        return page(str(error), 400)
    name = safe_name(filename)
    return download(encrypt(data, name, password), name + ".enc")


@app.post("/decrypt")
def decrypt_file():
    try:
        data, _, password = read_form()
        name, plain = decrypt(data, password)
    except (ValueError, DecryptError) as error:
        return page(str(error), 400)
    return download(plain, safe_name(name))


@app.get("/health")
def health():
    return {"status": "ok"}


@app.errorhandler(413)
def too_large(_error):
    return page("File is larger than 5 MB.", 413)


@app.after_request
def headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.endpoint != "static":
        response.headers["Cache-Control"] = "no-store"
    return response


if __name__ == "__main__":
    app.run(port=5000)
