"""SignHub 서비스 B — 전자서명 검증 (공개키, RSA-PSS / SHA-256)."""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path

from flask import render_template, request

from signhub_common.config import ConfigError, ServiceConfig
from signhub_common.crypto import MAX_DOCUMENT_SIZE, SIGNATURE_SIZE, KeyLoadError, load_public_key, verify_document
from signhub_common.web import create_service_app, run_app

log = logging.getLogger("signhub.service_b")
ROOT = Path(__file__).resolve().parent


def create_app(config: ServiceConfig | None = None, *, key_path: str | None = None, metadata=None, jwks=None):
    config = config or ServiceConfig.from_env()
    public_key = load_public_key(key_path or os.environ.get("PUBLIC_KEY_PATH", "/run/signhub/public_key.pem"))
    app, auth = create_service_app(__name__, config, root_path=str(ROOT), metadata=metadata, jwks=jwks)

    @app.get("/")
    @auth.page_login_required
    def index():
        return render_template("index.html")

    @app.post("/verify")
    @auth.api_login_required
    def verify():
        document = request.files.get("document")
        signature_file = request.files.get("signature")
        if document is None or not document.filename:
            return render_template("index.html", error="문서 파일을 선택하세요."), 400
        if signature_file is None or not signature_file.filename:
            return render_template("index.html", error="전자서명 파일을 선택하세요."), 400

        data = document.stream.read(MAX_DOCUMENT_SIZE + 1)
        if len(data) > MAX_DOCUMENT_SIZE:
            return render_template("index.html", error="문서는 최대 10MB까지 업로드할 수 있습니다."), 413

        signature = signature_file.stream.read(SIGNATURE_SIZE + 1)
        if len(signature) != SIGNATURE_SIZE:
            return render_template(
                "index.html",
                error=f"전자서명 파일 형식이 올바르지 않습니다. 서명 파일은 {SIGNATURE_SIZE}바이트여야 합니다.",
            ), 400

        valid = verify_document(public_key, data, signature)
        log.info("서명 검증: user=%s, 결과=%s", auth.current().username, "성공" if valid else "실패")
        # 서명 불일치도 정상 처리된 검증 결과이므로 HTTP 200
        return render_template("index.html", result="success" if valid else "failure")

    return app


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        application = create_app()
    except (ConfigError, KeyLoadError) as exc:
        log.error("시작 실패: %s", exc)
        sys.exit(1)
    run_app(application, int(os.environ.get("PORT", "5002")))
