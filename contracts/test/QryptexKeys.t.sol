// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {QryptexBase} from "./Base.t.sol";
import {QryptexKeys} from "../src/QryptexKeys.sol";

contract KeyCheckHarness {
    QryptexKeys immutable k;

    constructor(QryptexKeys k_) {
        k = k_;
    }

    /// Plain byte-by-byte version of the FIPS 203 modulus check, for differential fuzzing against the assembly one.
    function naive(bytes calldata b) external pure returns (bool) {
        if (b.length != 1216) return false;
        for (uint256 i = 0; i < 1152; i += 3) {
            uint256 b0 = uint8(b[i]);
            uint256 b1 = uint8(b[i + 1]);
            uint256 b2 = uint8(b[i + 2]);
            if ((b0 | ((b1 & 0x0f) << 8)) >= 3329) return false;
            if (((b1 >> 4) | (b2 << 4)) >= 3329) return false;
        }
        return true;
    }
}

contract QryptexKeysTest is QryptexBase {
    event KeyPublished(
        address indexed owner, uint32 indexed version, bytes32 keyHash, address blob, uint64 chainBlock, bool rotation
    );
    event KeyRetired(address indexed owner, uint32 indexed version, uint64 chainBlock);

    function test_register_storesBundleAndHash() public {
        vm.expectEmit(true, true, false, false);
        emit KeyPublished(alice, 1, bytes32(0), address(0), 0, false);
        uint32 v = _register(alice, aliceKey);
        assertEq(v, 1);
        assertEq(keys.keyBundle(alice, 1), aliceKey);
        assertEq(keys.keyRecord(alice, 1).keyHash, keccak256(aliceKey));
        assertEq(keys.keyRecord(alice, 1).keyHash, vm.parseJsonBytes32(fx, ".keyHashes.alice"), "same hash as the browser");
        (uint32 cur, bool active, bytes32 h,,, bytes memory b) = keys.currentKey(alice);
        assertEq(cur, 1);
        assertTrue(active);
        assertEq(h, keccak256(aliceKey));
        assertEq(b, aliceKey);
        assertTrue(keys.isActive(alice, 1));
        assertEq(keys.totalWallets(), 1);
        assertEq(keys.totalKeys(), 1);
    }

    function test_blob_isInertCode() public {
        _register(alice, aliceKey);
        address blob = keys.keyRecord(alice, 1).blob;
        assertEq(blob.code.length, 1217);
        assertEq(uint8(blob.code[0]), 0, "starts with STOP");
        (bool ok, bytes memory ret) = blob.call("anything");
        assertTrue(ok);
        assertEq(ret.length, 0);
    }

    function test_register_twice_refused() public {
        _register(alice, aliceKey);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(QryptexKeys.KeyRefused.selector, K_ALREADY_REGISTERED));
        keys.registerKey(carolKey);
    }

    function test_register_badShapes_refused() public {
        bytes memory short_ = new bytes(1215);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(QryptexKeys.KeyRefused.selector, K_BAD_LENGTH));
        keys.registerKey(short_);

        bytes memory zeroX = bytes.concat(aliceKey);
        for (uint256 i = 1184; i < 1216; i++) zeroX[i] = 0;
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(QryptexKeys.KeyRefused.selector, K_ZERO_X25519));
        keys.registerKey(zeroX);

        bytes memory badKem = bytes.concat(aliceKey);
        badKem[600] = 0xff;
        badKem[601] = 0xff; // coefficient 0xfff
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(QryptexKeys.KeyRefused.selector, K_BAD_MLKEM));
        keys.registerKey(badKem);
        assertEq(keys.totalKeys(), 0);
    }

    /// Parity with NIST ACVP "encapsulationKeyCheck" (ML-KEM-768) and with the browser check.
    function test_acvp_keyCheck_parity() public view {
        uint256 nValid = vm.parseJsonUint(fx, ".validCount");
        uint256 nInvalid = vm.parseJsonUint(fx, ".invalidCount");
        assertGt(nValid, 0);
        assertGt(nInvalid, 0);
        for (uint256 i = 0; i < nValid; i++) {
            bytes memory b = vm.parseJsonBytes(fx, string.concat(".validKeys[", vm.toString(i), "]"));
            assertEq(keys.checkBundle(b), 0, "valid ACVP key accepted");
        }
        for (uint256 i = 0; i < nInvalid; i++) {
            bytes memory b = vm.parseJsonBytes(fx, string.concat(".invalidKeys[", vm.toString(i), "]"));
            assertEq(keys.checkBundle(b), K_BAD_MLKEM, "invalid ACVP key refused");
        }
    }

    function testFuzz_modulusCheck_matchesNaive(bytes32 seed, uint16 poke, uint8 val) public {
        KeyCheckHarness h = new KeyCheckHarness(keys);
        bytes memory b = bytes.concat(aliceKey);
        // Start from a valid key and poke one byte so both outcomes are reached often.
        b[poke % 1216] = bytes1(val);
        b[uint256(seed) % 1216] = bytes1(uint8(uint256(seed) >> 8));
        bool naive = h.naive(b);
        uint256 bits = keys.checkBundle(b);
        assertEq((bits & K_BAD_MLKEM) == 0, naive);
    }

    function testFuzz_randomBytes_neverRegisterUnlessValid(bytes calldata junk) public {
        uint256 bits = keys.checkBundle(junk);
        vm.prank(carol);
        if (bits != 0) {
            vm.expectRevert(abi.encodeWithSelector(QryptexKeys.KeyRefused.selector, bits));
            keys.registerKey(junk);
        } else {
            keys.registerKey(junk);
            assertEq(keys.keyBundle(carol, 1), junk);
        }
    }

    function test_rotate_keepsOldVersions() public {
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(QryptexKeys.KeyRefused.selector, K_NOT_REGISTERED));
        keys.rotateKey(bobKey);

        _register(bob, bobKey);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(QryptexKeys.KeyRefused.selector, K_SAME_KEY));
        keys.rotateKey(bobKey);

        vm.prank(bob);
        uint32 v2 = keys.rotateKey(bobKey2);
        assertEq(v2, 2);
        assertEq(keys.keyBundle(bob, 1), bobKey, "v1 still readable");
        assertEq(keys.keyBundle(bob, 2), bobKey2);
        assertFalse(keys.isActive(bob, 1));
        assertTrue(keys.isActive(bob, 2));
        assertEq(keys.totalWallets(), 1);
        assertEq(keys.totalKeys(), 2);
        // Rotating back to an older bundle is allowed (it becomes a new version).
        vm.prank(bob);
        assertEq(keys.rotateKey(bobKey), 3);
    }

    function test_retire_thenRotateResumes() public {
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(QryptexKeys.KeyRefused.selector, K_NOT_REGISTERED));
        keys.retireKey();

        _register(alice, aliceKey);
        vm.expectEmit(true, true, false, false);
        emit KeyRetired(alice, 1, 0);
        vm.prank(alice);
        keys.retireKey();
        (uint32 v, bool active, uint40 at) = keys.status(alice);
        assertEq(v, 1);
        assertFalse(active);
        assertEq(at, block.timestamp);
        assertFalse(keys.isActive(alice, 1));
        assertEq(keys.keyBundle(alice, 1), aliceKey, "retired key still readable");

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(QryptexKeys.KeyRefused.selector, K_NOT_ACTIVE));
        keys.retireKey();

        vm.prank(alice);
        keys.rotateKey(carolKey);
        assertTrue(keys.isActive(alice, 2));
    }

    function test_nobodyElseCanChangeAWalletsKey() public {
        _register(alice, aliceKey);
        // Carol's actions only ever touch Carol's own entry.
        vm.startPrank(carol);
        vm.expectRevert(abi.encodeWithSelector(QryptexKeys.KeyRefused.selector, K_NOT_REGISTERED));
        keys.retireKey();
        vm.expectRevert(abi.encodeWithSelector(QryptexKeys.KeyRefused.selector, K_NOT_REGISTERED));
        keys.rotateKey(carolKey);
        keys.registerKey(aliceKey); // copying Alice's public key only makes notes to Carol readable by Alice
        vm.stopPrank();
        assertTrue(keys.isActive(alice, 1));
        assertEq(keys.keyBundle(alice, 1), aliceKey);
        assertEq(keys.keyBundle(alice, 2).length, 0);
    }

    function test_unknownVersion_isEmpty() public view {
        assertEq(keys.keyBundle(alice, 7).length, 0);
        assertFalse(keys.isActive(alice, 0));
        (uint32 v, bool active,,,, bytes memory b) = keys.currentKey(alice);
        assertEq(v, 0);
        assertFalse(active);
        assertEq(b.length, 0);
    }

    function test_chainBlock_fallsBackOffArbitrum() public {
        vm.roll(12345);
        assertEq(keys.chainBlock(), 12345);
    }

    function test_noAdminSurface() public view {
        // The ABI has no owner, admin, pause, upgrade or withdraw function.
        bytes4[5] memory sels = [bytes4(keccak256("owner()")), bytes4(keccak256("pause()")), bytes4(keccak256("upgradeTo(address)")),
            bytes4(keccak256("transferOwnership(address)")), bytes4(keccak256("withdraw()"))];
        for (uint256 i = 0; i < sels.length; i++) {
            (bool ok,) = address(keys).staticcall(abi.encodeWithSelector(sels[i]));
            assertFalse(ok);
            (ok,) = address(inbox).staticcall(abi.encodeWithSelector(sels[i]));
            assertFalse(ok);
        }
    }
}
