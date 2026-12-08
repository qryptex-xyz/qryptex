// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {QryptexKeys} from "../src/QryptexKeys.sol";
import {QryptexInbox} from "../src/QryptexInbox.sol";

/// Shared setup: real key bundles and a real sealed note from test/fixtures/keys.json
/// (made by scripts/make-forge-fixtures.ts with the site's own crypto module).
abstract contract QryptexBase is Test {
    QryptexKeys keys;
    QryptexInbox inbox;
    string fx;

    address alice = makeAddr("alice");
    address bob = makeAddr("bob");
    address carol = makeAddr("carol");

    bytes aliceKey;
    bytes bobKey;
    bytes carolKey;
    bytes bobKey2;
    bytes kemPart;
    bytes sealedPart;

    // Reason bits copied as literals so vm.prank is not consumed by a getter call (parity tested below).
    uint256 constant K_BAD_LENGTH = 1;
    uint256 constant K_BAD_MLKEM = 2;
    uint256 constant K_ZERO_X25519 = 4;
    uint256 constant K_ALREADY_REGISTERED = 8;
    uint256 constant K_NOT_REGISTERED = 16;
    uint256 constant K_SAME_KEY = 32;
    uint256 constant K_NOT_ACTIVE = 64;
    uint256 constant I_ZERO_RECIPIENT = 1;
    uint256 constant I_NO_KEY = 2;
    uint256 constant I_KEY_RETIRED = 4;
    uint256 constant I_STALE_VERSION = 8;
    uint256 constant I_BAD_KEM = 16;
    uint256 constant I_BAD_SEALED = 32;
    uint256 constant I_BLOCKED = 64;
    uint256 constant A_NO_NOTE = 1;
    uint256 constant A_NOT_RECIPIENT = 2;
    uint256 constant A_ALREADY_ACKED = 4;

    function test_reasonBits_parity() public view {
        assertEq(keys.R_BAD_LENGTH(), K_BAD_LENGTH);
        assertEq(keys.R_BAD_MLKEM(), K_BAD_MLKEM);
        assertEq(keys.R_ZERO_X25519(), K_ZERO_X25519);
        assertEq(keys.R_ALREADY_REGISTERED(), K_ALREADY_REGISTERED);
        assertEq(keys.R_NOT_REGISTERED(), K_NOT_REGISTERED);
        assertEq(keys.R_SAME_KEY(), K_SAME_KEY);
        assertEq(keys.R_NOT_ACTIVE(), K_NOT_ACTIVE);
        assertEq(inbox.R_ZERO_RECIPIENT(), I_ZERO_RECIPIENT);
        assertEq(inbox.R_NO_KEY(), I_NO_KEY);
        assertEq(inbox.R_KEY_RETIRED(), I_KEY_RETIRED);
        assertEq(inbox.R_STALE_VERSION(), I_STALE_VERSION);
        assertEq(inbox.R_BAD_KEM(), I_BAD_KEM);
        assertEq(inbox.R_BAD_SEALED(), I_BAD_SEALED);
        assertEq(inbox.R_BLOCKED(), I_BLOCKED);
        assertEq(inbox.R_NO_NOTE(), A_NO_NOTE);
        assertEq(inbox.R_NOT_RECIPIENT(), A_NOT_RECIPIENT);
        assertEq(inbox.R_ALREADY_ACKED(), A_ALREADY_ACKED);
    }

    function setUp() public virtual {
        keys = new QryptexKeys();
        inbox = new QryptexInbox(keys);
        fx = vm.readFile("test/fixtures/keys.json");
        aliceKey = vm.parseJsonBytes(fx, ".bundles.alice");
        bobKey = vm.parseJsonBytes(fx, ".bundles.bob");
        carolKey = vm.parseJsonBytes(fx, ".bundles.carol");
        bobKey2 = vm.parseJsonBytes(fx, ".bundles.bob-v2");
        kemPart = vm.parseJsonBytes(fx, ".sealedNote.kemPart");
        sealedPart = vm.parseJsonBytes(fx, ".sealedNote.sealed");
    }

    function _register(address who, bytes memory bundle) internal returns (uint32 v) {
        vm.prank(who);
        v = keys.registerKey(bundle);
    }

    function _send(address from, address to, uint32 v) internal returns (uint256 id) {
        vm.prank(from);
        id = inbox.send(to, v, kemPart, sealedPart);
    }

    function _sealedOfLen(uint256 len, uint8 version) internal pure returns (bytes memory b) {
        b = new bytes(len);
        if (len > 0) b[0] = bytes1(version);
    }
}
