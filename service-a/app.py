"""SignHub 서비스 A — 문서 전자서명 (RSA-PSS / SHA-256)."""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path

from flask import Response, render_template, request

from signhub_common.config import ConfigError, ServiceConfig
from signhub_common.crypto import MAX_DOCUMENT_SIZE, KeyLoadError, load_private_key, sign_document
from signhub_common.web import create_service_app, run_app

log = logging.getLogger("signhub.service_a")
ROOT = Path(__file__).resolve().parent


def create_app(config: ServiceConfig | None = None, *, key_path: str | None = None, metadata=None, jwks=None):
    config = config or ServiceConfig.from_env()
    # 키가 없으면 앱이 요청을 받기 전에 명확히 실패한다.
    private_key = load_private_key(key_path or os.environ.get("PRIVATE_KEY_PATH", "/run/signhub/private_key.pem"))
    app, auth = create_service_app(__name__, config, root_path=str(ROOT), metadata=metadata, jwks=jwks)

    @app.get("/")
    @auth.page_login_required
    def index():
        return render_template("index.html")

    @app.post("/sign")
    @auth.api_login_required
    def sign():
        upload = request.files.get("document")
        if upload is None or not upload.filename:
            return render_template("index.html", error="문서 파일을 선택하세요."), 400

        data = upload.stream.read(MAX_DOCUMENT_SIZE + 1)
        if len(data) > MAX_DOCUMENT_SIZE:
            return render_template("index.html", error="문서는 최대 10MB까지 업로드할 수 있습니다."), 413

        signature = sign_document(private_key, data)
        log.info("서명 생성: user=%s, 문서 크기=%d bytes", auth.current().username, len(data))
        return Response(
            signature,
            mimetype="application/octet-stream",
            headers={"Content-Disposition": 'attachment; filename="signature.sig"'},
        )

    return app


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        application = create_app()
    except (ConfigError, KeyLoadError) as exc:
        log.error("시작 실패: %s", exc)
        sys.exit(1)
    run_app(application, int(os.environ.get("PORT", "5001")))
