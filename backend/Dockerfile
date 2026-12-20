# Reviewed source remediation only. No build or application execution is authorized.
FROM python:3.13.18-alpine3.25@sha256:8f4d8ec8d5b2dfa4e337d6d8daf296a1f71203635ba2a1986873e3f617ec8391 AS os-patched
ENV LANG=C.UTF-8 LC_ALL=C.UTF-8
ARG SECURITY_REVIEW
RUN test "$SECURITY_REVIEW" = "review-cleared"
# Exact signed Alpine packages; no glibc or compatibility package is introduced.
ADD --checksum=sha256:c052b732278c0ddae64ae49c1e1c0c0243a2657402a3dbd2028d6e75f24b1c8b https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64/busybox-1.38.0-r13.apk /tmp/os-patches/busybox-1.38.0-r13.apk
ADD --checksum=sha256:dff14c9e59422138bc9317b8a6eedaf23aae8ed05b82b02a7d3a1dbf12cad7a4 https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64/busybox-binsh-1.38.0-r13.apk /tmp/os-patches/busybox-binsh-1.38.0-r13.apk
ADD --checksum=sha256:5933ae84f4ad0d1e60752ff39a8016e4a649f0e6817f3cb712f82234a7e97b0f https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64/ssl_client-1.38.0-r13.apk /tmp/os-patches/ssl_client-1.38.0-r13.apk
ADD --checksum=sha256:043c7afb6f3397f4d21f11cb5ddcd00de36a9b2d82477c73dee37b46b9bad236 https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64/sqlite-libs-3.54.1-r1.apk /tmp/os-patches/sqlite-libs-3.54.1-r1.apk
RUN --network=none apk add --no-network --no-cache --repositories-file /dev/null /tmp/os-patches/busybox-1.38.0-r13.apk /tmp/os-patches/busybox-binsh-1.38.0-r13.apk /tmp/os-patches/ssl_client-1.38.0-r13.apk /tmp/os-patches/sqlite-libs-3.54.1-r1.apk && \
    apk info --installed 'busybox=1.38.0-r13' && \
    apk info --installed 'busybox-binsh=1.38.0-r13' && \
    apk info --installed 'ssl_client=1.38.0-r13' && \
    apk info --installed 'sqlite-libs=3.54.1-r1' && \
    rm -rf /usr/local/lib/python3.13/site-packages/pip /usr/local/lib/python3.13/site-packages/pip-*.dist-info /usr/local/lib/python3.13/ensurepip /usr/local/bin/pip* /tmp/os-patches

# Official CPython 3.13 backport for CVE-2026-124249; source-only plan, not applied.
ADD --checksum=sha256:d88db01f53951c92be73570dc4005907349ec5da4a34f4beeaf808ed87dc5909 --chmod=444 https://raw.githubusercontent.com/python/cpython/56d893d8d44b75f2bd70d41d4a943346247d4603/Lib/http/cookiejar.py /usr/local/lib/python3.13/http/cookiejar.py
RUN --network=none rm -f /usr/local/lib/python3.13/http/__pycache__/cookiejar.*.pyc /usr/local/lib/python3.13/http/cookiejar.pyc /usr/local/lib/python3.13/http/cookiejar.pyo

FROM os-patched AS dependencies
# Accident guard only: approval must come from a completed evidence review.
ARG SECURITY_REVIEW
RUN test "$SECURITY_REVIEW" = "review-cleared"

ENV PYTHONDONTWRITEBYTECODE=1 HOME=/tmp
WORKDIR /app
RUN mkdir /opt/venv && chown 10001:10001 /app /opt/venv && mkdir -m 755 /tmp/python-wheels
COPY install_wheels.py /opt/install_wheels.py
COPY wheel-install-plan.json /opt/wheel-install-plan.json
ADD --checksum=sha256:ba0efaa9080b619ff2f3459d1d500c57bddea4a6b424b60a91141db6fd2f08bc --chmod=444 https://files.pythonhosted.org/packages/10/cb/f2ad4230dc2eb1a74edf38f1a38b9b52277f75bef262d8908e60d957e13c/blinker-1.9.0-py3-none-any.whl /tmp/python-wheels/blinker-1.9.0-py3-none-any.whl
ADD --checksum=sha256:8bb5376d2006950386f8c6427613334a2acadc5f559cb80e638d00b4df957e37 --chmod=444 https://files.pythonhosted.org/packages/31/7d/164b7ffc8624fe9efb4221bf9af485d5c1e41b9ae118045d2b6dc5457d8b/click-8.5.1-py3-none-any.whl /tmp/python-wheels/click-8.5.1-py3-none-any.whl
ADD --checksum=sha256:f4bcbefc124291925f1a26446da31a5178f9483862233b23c0c96a20701f670c --chmod=444 https://files.pythonhosted.org/packages/7f/9c/34f6962f9b9e9c71f6e5ed806e0d0ff03c9d1b0b2340088a0cf4bce09b18/flask-3.1.3-py3-none-any.whl /tmp/python-wheels/flask-3.1.3-py3-none-any.whl
ADD --checksum=sha256:c6242fc49e35958c8b15141343aa660db5fc54d4f13a1db01a3f5891b98700ef --chmod=444 https://files.pythonhosted.org/packages/04/96/92447566d16df59b2a776c0fb82dbc4d9e07cd95062562af01e408583fc4/itsdangerous-2.2.0-py3-none-any.whl /tmp/python-wheels/itsdangerous-2.2.0-py3-none-any.whl
ADD --checksum=sha256:85ece4451f492d0c13c5dd7c13a64681a86afae63a5f347908daf103ce6d2f67 --chmod=444 https://files.pythonhosted.org/packages/62/a1/3d680cbfd5f4b8f15abc1d571870c5fc3e594bb582bc3b64ea099db13e56/jinja2-3.1.6-py3-none-any.whl /tmp/python-wheels/jinja2-3.1.6-py3-none-any.whl
ADD --checksum=sha256:2628d3a8cb648ecebb3c5d6b0a1052d400e4d8b7ac0fb786be8d285b50040d17 --chmod=444 https://files.pythonhosted.org/packages/ab/5f/801ce02a02e7aee0f784b1ec7843026178f6adeb9c93ac67eb1992a9a84d/markupsafe-3.0.4-cp313-cp313-musllinux_1_2_x86_64.whl /tmp/python-wheels/markupsafe-3.0.4-cp313-cp313-musllinux_1_2_x86_64.whl
ADD --checksum=sha256:6392e50c78460ba618e5b21f08a71f59c99ce99cdc6cf6e3dd7e6ccca8754fab --chmod=444 https://files.pythonhosted.org/packages/a1/38/df03f564f43cec2684823f3cccae1a652ee7face1cbaa76fb223096e64d7/werkzeug-3.1.9-py3-none-any.whl /tmp/python-wheels/werkzeug-3.1.9-py3-none-any.whl
USER 10001:10001
RUN --network=none python -I -S -m venv --without-pip /opt/venv && python -I -S /opt/install_wheels.py

FROM os-patched AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FLASK_DEBUG=0 \
    HOME=/tmp
WORKDIR /app
COPY --from=dependencies /opt/venv /opt/venv
COPY main.py ./
COPY server/ ./server/
COPY tests/ ./tests/
USER 10001:10001
EXPOSE 8080
CMD ["/opt/venv/bin/python", "-m", "flask", "--app", "main", "run", "--reload", "--no-debugger", "--without-threads", "--host", "0.0.0.0", "--port", "8080"]
