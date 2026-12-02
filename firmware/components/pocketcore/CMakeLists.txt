idf_component_register(
    SRCS "src/hashset.c" "src/dns_msg.c" "src/default_blocklist.c" "src/webutil.c" "src/blfile.c" "src/bloom.c" "src/bypass.c" "src/bypass_domains.c" "src/mlfeat.c" "src/mlfile.c" "src/devstats.c" "src/manifest.c" "src/sigverify.c" "src/dotframe.c" "src/auth_core.c"
    INCLUDE_DIRS "include"
    REQUIRES mbedtls
)
