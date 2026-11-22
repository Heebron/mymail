FROM scratch

# The binary is built and compressed by `make compress-mymail` or `make image`.
COPY --chmod=0755 mymail /mymail

ENTRYPOINT ["/mymail"]