#!/usr/bin/env python3
"""Write message-generator tests that target a running SV2 pool endpoint.

    mg_tests.py <out_dir> <host> <port> <authority_base58>

stratum-mining/stratum-message-generator (MG) is SRI's scripted SV2 peer:
a test is a JSON file of messages to send and checks on the frames that
come back, one check per frame, in order.  Its own tests start SRI roles
first; these start nothing and connect, as a mining client, to the
endpoint given.  Every message is defined inline, so the tests do not
depend on MG's relative module paths.  Each file is one connection.
"""
import json
import os
import sys

USER = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.mg"
EASY = [255] * 32


def setup(id_, flags=0, protocol=0, lo=2, hi=2):
    return {"message": {"type": "SetupConnection", "protocol": protocol, "min_version": lo, "max_version": hi,
                        "flags": flags, "endpoint_host": "", "endpoint_port": 0, "vendor": "SRI MG",
                        "hardware_version": "", "firmware": "", "device_id": ""}, "id": id_}


def open_standard(id_, request_id):
    return {"message": {"type": "OpenStandardMiningChannel", "request_id": request_id, "user_identity": USER,
                        "nominal_hash_rate": 10, "max_target": EASY}, "id": id_}


def open_extended(id_, request_id, min_extranonce_size):
    return {"message": {"type": "OpenExtendedMiningChannel", "request_id": request_id, "user_identity": USER,
                        "nominal_hash_rate": 10, "max_target": EASY, "min_extranonce_size": min_extranonce_size},
            "id": id_}


def msg_type(t):
    return {"type": "match_message_type", "value": t}


def field(sub, message, name, value):
    return {"type": "match_message_field", "value": [sub, message, [[name, value]]]}


def action(ids, results, doc):
    return {"message_ids": ids, "role": "client", "results": results, "actiondoc": doc}


# name -> (doc, common messages, mining messages, actions)
TESTS = {
    "mg-standard-channel": (
        "SetupConnection, then a standard channel: .Success echoing request_id 7, a NewMiningJob, a SetNewPrevHash",
        [setup("setup")], [open_standard("open", 7)],
        [action(["setup"], [msg_type("0x01")], "SetupConnection.Success"),
         action(["open"], [field("MiningProtocol", "OpenStandardMiningChannelSuccess", "request_id", {"U32": 7}),
                           msg_type("0x15"), msg_type("0x20")], "channel, job, prev hash")]),
    "mg-extended-channel": (
        "SetupConnection with REQUIRES_VERSION_ROLLING, then an extended channel asking for 8 bytes: .Success with "
        "extranonce_size 8, a NewExtendedMiningJob, a SetNewPrevHash",
        [setup("setup", flags=4)], [open_extended("open", 9, 8)],
        [action(["setup"], [msg_type("0x01")], "SetupConnection.Success"),
         action(["open"], [field("MiningProtocol", "OpenExtendedMiningChannelSuccess", "extranonce_size", {"U16": 8}),
                           msg_type("0x1f"), msg_type("0x20")], "channel, job, prev hash")]),
    "mg-extranonce-too-large": (
        "An extended channel asking for 16 rollable bytes is refused with OpenMiningChannel.Error",
        [setup("setup", flags=4)], [open_extended("open", 11, 16)],
        [action(["setup"], [msg_type("0x01")], "SetupConnection.Success"),
         action(["open"], [msg_type("0x12")], "OpenMiningChannel.Error")]),
    "mg-unsupported-protocol": (
        "SetupConnection for the job declaration protocol is refused with SetupConnection.Error",
        [setup("setup", protocol=1)], [],
        [action(["setup"], [msg_type("0x02")], "SetupConnection.Error")]),
    "mg-version-mismatch": (
        "SetupConnection offering only version 3 is refused with SetupConnection.Error",
        [setup("setup", lo=3, hi=3)], [],
        [action(["setup"], [msg_type("0x02")], "SetupConnection.Error")]),
    # On an extended channel: MG's mining_sv2 2.0.0 decodes NewMiningJob's
    # merkle_root as a length-prefixed B032 where the spec and current SRI
    # have a fixed U256, so MG cannot read a conformant NewMiningJob's fields.
    "mg-invalid-share": (
        "A share with an arbitrary nonce on the channel's own job is refused with SubmitShares.Error",
        [setup("setup", flags=4)],
        [open_extended("open", 13, 8),
         {"message": {"type": "SubmitSharesExtended", "channel_id": 0, "sequence_number": 0, "job_id": 0,
                      "nonce": 1, "ntime": 0, "version": 536870912, "extranonce": [1, 2, 3, 4, 5, 6, 7, 8]},
          "replace_fields": [["channel_id", "channel"], ["job_id", "job"]], "id": "share"}],
        [action(["setup"], [msg_type("0x01")], "SetupConnection.Success"),
         action(["open"], [{"type": "get_message_field",
                            "value": ["MiningProtocol", "OpenExtendedMiningChannelSuccess", [["channel_id", "channel"]]]},
                           {"type": "get_message_field",
                            "value": ["MiningProtocol", "NewExtendedMiningJob", [["job_id", "job"]]]},
                           msg_type("0x20")], "channel and job ids saved"),
         action(["share"], [msg_type("0x1d")], "SubmitShares.Error")]),
}


def main():
    out, host, port, key = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
    os.makedirs(out, exist_ok=True)
    for name, (doc, common, mining, actions) in TESTS.items():
        ids = [m["id"] for m in common + mining]
        test = {
            "version": "2",
            "doc": [doc],
            "common_messages": common,
            "mining_messages": mining,
            "frame_builders": [{"type": "automatic", "message_id": i} for i in ids],
            "actions": actions,
            "setup_commands": [],
            "execution_commands": [],
            "cleanup_commands": [],
            "role": "client",
            "downstream": {"ip": host, "port": port, "pub_key": key},
        }
        with open(os.path.join(out, name + ".json"), "w") as f:
            json.dump(test, f, indent=1)
        print(name)


if __name__ == "__main__":
    main()
