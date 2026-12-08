// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {QryptexBase} from "./Base.t.sol";
import {QryptexInbox} from "../src/QryptexInbox.sol";

contract QryptexInboxTest is QryptexBase {
    event NoteSent(
        uint256 indexed id,
        address indexed from,
        address indexed to,
        uint32 keyVersion,
        uint64 chainBlock,
        bytes32 digest,
        bytes kemPart,
        bytes sealedPart
    );
    event NoteAcked(uint256 indexed id, address indexed to, uint40 ackedAt);

    function setUp() public override {
        super.setUp();
        _register(bob, bobKey);
        _register(alice, aliceKey);
    }

    function test_send_storesMetadataAndLogsCiphertext() public {
        vm.roll(777);
        vm.warp(1_800_000_000);
        bytes32 digest = keccak256(abi.encodePacked(kemPart, sealedPart));
        vm.expectEmit(true, true, true, true);
        emit NoteSent(1, alice, bob, 1, 777, digest, kemPart, sealedPart);
        uint256 id = _send(alice, bob, 1);
        assertEq(id, 1);
        QryptexInbox.Note memory n = inbox.note(1);
        assertEq(n.from, alice);
        assertEq(n.to, bob);
        assertEq(n.keyVersion, 1);
        assertEq(n.sentAt, 1_800_000_000);
        assertEq(n.ackedAt, 0);
        assertEq(n.size, kemPart.length + sealedPart.length);
        assertEq(n.chainBlock, 777);
        assertEq(n.digest, digest);
        assertEq(inbox.inboxCount(bob), 1);
        assertEq(inbox.outboxCount(alice), 1);
        assertEq(inbox.uniqueSenders(), 1);
        (uint256 notes, uint256 senders, uint256 acks, uint256 wallets, uint256 versions) = inbox.stats();
        assertEq(notes, 1);
        assertEq(senders, 1);
        assertEq(acks, 0);
        assertEq(wallets, 2);
        assertEq(versions, 2);
    }

    function test_send_refusals() public {
        vm.startPrank(alice);
        vm.expectRevert(abi.encodeWithSelector(QryptexInbox.SendRefused.selector, I_ZERO_RECIPIENT));
        inbox.send(address(0), 1, kemPart, sealedPart);
        vm.expectRevert(abi.encodeWithSelector(QryptexInbox.SendRefused.selector, I_NO_KEY));
        inbox.send(carol, 1, kemPart, sealedPart);
        vm.expectRevert(abi.encodeWithSelector(QryptexInbox.SendRefused.selector, I_STALE_VERSION));
        inbox.send(bob, 2, kemPart, sealedPart);
        vm.expectRevert(abi.encodeWithSelector(QryptexInbox.SendRefused.selector, I_BAD_KEM));
        inbox.send(bob, 1, new bytes(1119), sealedPart);
        vm.expectRevert(abi.encodeWithSelector(QryptexInbox.SendRefused.selector, I_BAD_SEALED));
        inbox.send(bob, 1, kemPart, _sealedOfLen(93, 1));
        vm.expectRevert(abi.encodeWithSelector(QryptexInbox.SendRefused.selector, I_BAD_SEALED));
        inbox.send(bob, 1, kemPart, _sealedOfLen(95, 1));
        vm.expectRevert(abi.encodeWithSelector(QryptexInbox.SendRefused.selector, I_BAD_SEALED));
        inbox.send(bob, 1, kemPart, _sealedOfLen(94, 2));
        vm.expectRevert(abi.encodeWithSelector(QryptexInbox.SendRefused.selector, I_BAD_SEALED));
        inbox.send(bob, 1, kemPart, _sealedOfLen(4126, 1));
        vm.expectRevert(abi.encodeWithSelector(QryptexInbox.SendRefused.selector, I_BAD_SEALED));
        inbox.send(bob, 1, kemPart, "");
        vm.stopPrank();
        assertEq(inbox.noteCount(), 0);
    }

    function test_send_largestNoteFits() public {
        // 14 + 63*64 + 16 = 4062 bytes is the largest padded size under the 4096 cap.
        vm.prank(alice);
        uint256 id = inbox.send(bob, 1, kemPart, _sealedOfLen(4062, 1));
        assertEq(inbox.note(id).size, 1120 + 4062);
    }

    function test_send_afterRotation_onlyNewVersion() public {
        _send(alice, bob, 1);
        vm.prank(bob);
        keys.rotateKey(bobKey2);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(QryptexInbox.SendRefused.selector, I_STALE_VERSION));
        inbox.send(bob, 1, kemPart, sealedPart);
        _send(alice, bob, 2);
        assertEq(inbox.note(1).keyVersion, 1, "old note keeps its version");
        assertEq(inbox.note(2).keyVersion, 2);
    }

    function test_send_toRetiredKey_refused() public {
        vm.prank(bob);
        keys.retireKey();
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(QryptexInbox.SendRefused.selector, I_KEY_RETIRED));
        inbox.send(bob, 1, kemPart, sealedPart);
    }

    function test_block_onlyRecipientDecides() public {
        vm.prank(bob);
        inbox.setBlocked(alice, true);
        assertEq(inbox.checkSend(alice, bob, 1, 1120, sealedPart.length, 1), I_BLOCKED);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(QryptexInbox.SendRefused.selector, I_BLOCKED));
        inbox.send(bob, 1, kemPart, sealedPart);
        // Carol is not blocked; Alice cannot unblock herself on Bob's list.
        vm.prank(alice);
        inbox.setBlocked(alice, false);
        assertTrue(inbox.blocked(bob, alice));
        vm.prank(bob);
        inbox.setBlocked(alice, false);
        _send(alice, bob, 1);
    }

    function test_ack_onlyRecipient_once() public {
        uint256 id = _send(alice, bob, 1);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(QryptexInbox.AckRefused.selector, A_NOT_RECIPIENT));
        inbox.ack(id);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(QryptexInbox.AckRefused.selector, A_NO_NOTE));
        inbox.ack(99);
        vm.warp(1_900_000_000);
        vm.expectEmit(true, true, false, true);
        emit NoteAcked(id, bob, 1_900_000_000);
        vm.prank(bob);
        inbox.ack(id);
        assertEq(inbox.note(id).ackedAt, 1_900_000_000);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(QryptexInbox.AckRefused.selector, A_ALREADY_ACKED));
        inbox.ack(id);
        assertEq(inbox.ackCount(), 1);
    }

    function test_pages_newestFirst_andCapped() public {
        for (uint256 i = 0; i < 5; i++) _send(alice, bob, 1);
        _send(bob, alice, 1);
        (uint256[] memory ids,) = inbox.inboxPage(bob, 0, 3);
        assertEq(ids.length, 3);
        assertEq(ids[0], 5);
        assertEq(ids[2], 3);
        (ids,) = inbox.inboxPage(bob, 3, 10);
        assertEq(ids.length, 2);
        assertEq(ids[1], 1);
        (ids,) = inbox.inboxPage(bob, 10, 10);
        assertEq(ids.length, 0);
        (ids,) = inbox.outboxPage(bob, 0, 10);
        assertEq(ids.length, 1);
        assertEq(ids[0], 6);
        (uint256[] memory l, QryptexInbox.Note[] memory ns) = inbox.latest(1000);
        assertEq(l.length, 6);
        assertEq(ns[0].from, bob);
        assertEq(inbox.uniqueSenders(), 2);
    }

    function test_pages_limitCappedAt100() public {
        for (uint256 i = 0; i < 101; i++) _send(alice, bob, 1);
        (uint256[] memory ids,) = inbox.inboxPage(bob, 0, 500);
        assertEq(ids.length, 100);
        (ids,) = inbox.latest(500);
        assertEq(ids.length, 100);
    }

    function testFuzz_sealedLength_rule(uint16 len) public view {
        uint256 l = uint256(len) % 5000;
        uint256 bits = inbox.checkSend(alice, bob, 1, 1120, l, 1);
        bool expectedOk = l >= 94 && l <= 4096 && (l - 30) % 64 == 0;
        assertEq(bits == 0, expectedOk);
    }

    function testFuzz_onlyRecipientCanAck(address caller) public {
        uint256 id = _send(alice, bob, 1);
        vm.prank(caller);
        if (caller == bob) {
            inbox.ack(id);
            assertGt(inbox.note(id).ackedAt, 0);
        } else {
            vm.expectRevert(abi.encodeWithSelector(QryptexInbox.AckRefused.selector, A_NOT_RECIPIENT));
            inbox.ack(id);
        }
    }

    function test_notPayable() public {
        vm.deal(alice, 1 ether);
        vm.prank(alice);
        (bool ok,) = address(inbox).call{value: 1}("");
        assertFalse(ok);
        vm.prank(alice);
        (ok,) = address(keys).call{value: 1}("");
        assertFalse(ok);
    }
}
