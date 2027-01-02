"""A small web page for triaging one email, or grouping several into campaigns.

It listens on 127.0.0.1 only. The email's HTML is never sent to the browser:
every value passes through display() and is then HTML-escaped. The pages contain
no scripts, and the browser is told to refuse any script or outside content.
"""

from io import BytesIO

from flask import Flask, Request, abort, render_template, request
from markupsafe import Markup

from .campaign import MAX_REPORTS, draft_replies, overview, triage_many
from .config import SetupError
from .parser import MAX_BYTES, EmailParseError
from .reply import reply_for
from .report import asks_for_text, display, held_back_text, split_drafts
from .triage import triage_bytes
from .verdict import MODES

HOST = "127.0.0.1"  # fixed on purpose: there is no login


class InMemoryRequest(Request):
    """Flask saves large uploads to a temporary file. Keep them in memory instead."""

    def _get_file_stream(self, *args, **kwargs):
        return BytesIO()


def show(value):
    """Applied to every {{ value }} in the templates, so none can be forgotten."""
    if isinstance(value, Markup) or not isinstance(value, str):
        return value
    return "\n".join(display(line) for line in value.split("\n"))


def create_app(client, provider, port=5000, trusted=None, history=None):
    app = Flask(__name__)
    app.request_class = InMemoryRequest
    app.jinja_options = {"finalize": show}
    app.jinja_env.globals["asks_for_text"] = asks_for_text
    app.config["MAX_CONTENT_LENGTH"] = MAX_BYTES + 100_000  # room for the form itself
    hosts = {f"{HOST}:{port}", f"localhost:{port}"}

    @app.before_request
    def only_from_this_page():
        # Other websites open in the browser could try to reach this server.
        if request.host not in hosts:
            abort(403)
        if request.method == "POST" and request.headers.get("Origin") not in {
                f"http://{host}" for host in hosts}:
            abort(403)

    @app.after_request
    def security_headers(response):
        response.headers.update({
            "Content-Security-Policy": "default-src 'none'; style-src 'self'; form-action 'self'; "
                                       "base-uri 'none'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "same-origin",
            "Cache-Control": "no-store"})
        return response

    @app.context_processor
    def for_every_page():
        return {"llm": client.name, "model": client.model,
                "split_drafts": split_drafts, "held_back_text": held_back_text}

    def message(title, text, status):
        return render_template("message.html", title=title, text=text), status

    @app.get("/")
    def index():
        return render_template("index.html", modes=MODES, most=MAX_REPORTS)

    @app.post("/triage")
    def triage():
        uploads = [upload for upload in request.files.getlist("email") if upload.filename]
        mode = request.form.get("mode", "defended")
        if not uploads:
            return message("No file chosen", "Go back and choose one or more .eml files.", 400)
        if len(uploads) > MAX_REPORTS:
            return message("Too many files", f"Choose at most {MAX_REPORTS} files at a time.", 400)
        if mode not in MODES:
            abort(400)
        try:
            if len(uploads) > 1:
                reports, campaigns = triage_many([(u.filename, u.read()) for u in uploads],
                                                 provider, client, mode, trusted, history=history)
                return render_template("campaigns.html", reports=reports, campaigns=campaigns,
                                       overview=overview(reports, campaigns), in_campaign=True,
                                       replies=draft_replies(reports, campaigns))
            result = triage_bytes(uploads[0].read(), provider, client, mode, trusted, history)
        except EmailParseError as error:
            return message("Needs manual review", f"PhishDat can't read this email: {error}.", 422)
        except SetupError as error:
            return message("The LLM isn't available", str(error), 503)
        return render_template("result.html", r=result, reply=reply_for(result))

    @app.errorhandler(413)
    def too_large(_):
        return message("Needs manual review", "This is more than 25 MB. Choose fewer or smaller files.", 413)

    return app


def run(client, provider, port, trusted=None, history=None):
    print(f"Open http://{HOST}:{port} in your browser. Press Ctrl+C to stop.")
    # load_dotenv=False: our own code reads .env, and Flask shouldn't act on it.
    create_app(client, provider, port, trusted, history).run(host=HOST, port=port, debug=False, load_dotenv=False)
