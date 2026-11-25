# Sourced by the gateway tests.  The development credentials of SRI's
# example configs (sv2-apps): a throwaway static key and a certificate,
# valid until 2106, from the development authority, whose secret key is
# public.  They prove nothing to anyone and are for tests only; a gateway
# that serves miners runs on a key file issued where its own authority key
# is kept (datum/README.md).
SV2_DEV_STATIC_KEY=2Zdzjqd9c7EB4C9FBuqyDNzErruL4DNrJHoL5jhdE6QVArUTR8
SV2_DEV_CERTIFICATE=11HpWbvGUzBwSTTVZMX6Dc1bVAupxFfvzkFqWfcQzXwVWWeCFQ6rQTDtrNbv4ncSx11gBb1trRbuhuCuXNptqbQBHnyx4VJKULV9e4AWew
SV2_DEV_AUTHORITY=9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72
# the members of a stratum_v2 config section that present them
SV2_DEV_KEYS="\"static_private_key\": \"$SV2_DEV_STATIC_KEY\", \"certificate\": \"$SV2_DEV_CERTIFICATE\", \"authority_public_key\": \"$SV2_DEV_AUTHORITY\""
