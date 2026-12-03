FROM ubuntu:22.04 AS build

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        cmake \
        git \
        libpcre2-dev \
        zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

ARG GMSSL_VERSION=v3.2.0
WORKDIR /src

RUN git clone --depth 1 --branch "${GMSSL_VERSION}" \
        https://github.com/guanzhi/GmSSL.git /src/GmSSL \
    && cmake -S /src/GmSSL -B /src/GmSSL/build -DCMAKE_BUILD_TYPE=Release \
    && cmake --build /src/GmSSL/build --parallel \
    && cmake --install /src/GmSSL/build \
    && ldconfig

COPY . /src/nginx-gmssl
WORKDIR /src/nginx-gmssl

RUN ./configure \
        --prefix=/usr/local/nginx \
        --sbin-path=/usr/sbin/nginx \
        --conf-path=/etc/nginx/nginx.conf \
        --pid-path=/run/nginx.pid \
        --error-log-path=/dev/stderr \
        --http-log-path=/dev/stdout \
        --with-http_ssl_module \
        --with-gmssl=/usr/local \
        --with-ld-opt="-Wl,-rpath,/usr/local/lib" \
    && make -j"$(nproc)" \
    && make install

FROM ubuntu:22.04 AS runtime

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        libpcre2-8-0 \
        zlib1g \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run /var/cache/nginx /var/log/nginx

COPY --from=build /usr/local /usr/local
COPY --from=build /usr/sbin/nginx /usr/sbin/nginx
COPY container/nginx.conf /etc/nginx/nginx.conf

EXPOSE 80 443
STOPSIGNAL SIGQUIT

ENTRYPOINT ["/usr/sbin/nginx"]
CMD ["-g", "daemon off;"]
