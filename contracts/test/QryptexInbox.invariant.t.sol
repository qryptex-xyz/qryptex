// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {QryptexKeys} from "../src/QryptexKeys.sol";
import {QryptexInbox} from "../src/QryptexInbox.sol";

/// Random sequences of register / rotate / retire / send / ack / block from five wallets.
contract QryptexActor is Test {
    QryptexKeys public keys;
    QryptexInbox public inbox;
    address[5] public wallets;
    bytes[4] internal bundles;
    bytes internal kemPart;
    bytes internal sealedPart;

    uint256 public sends;
    uint256 public acks;
    mapping(address => bool) public sentGhost;
    uint256 public distinctSenders;
    mapping(uint256 => bytes32) public digestAt; // ghost: digest at creation
    mapping(uint256 => address) public fromAt;

    constructor(QryptexKeys k, QryptexInbox i, bytes[4] memory b, bytes memory kp, bytes memory sp) {
        keys = k;
        inbox = i;
        bundles = b;
        kemPart = kp;
        sealedPart = sp;
        for (uint256 j = 0; j < 5; j++) wallets[j] = address(uint160(0x1000 + j));
    }

    function register(uint8 w, uint8 b) external {
        address who = wallets[w % 5];
        bytes memory bundle = bundles[b % 4];
        (uint32 v,,) = keys.status(who);
        if (v == 0) {
            vm.prank(who);
            keys.registerKey(bundle);
        } else if (keys.checkRotate(who, bundle) == 0) {
            vm.prank(who);
            keys.rotateKey(bundle);
        }
    }

    function retire(uint8 w) external {
        address who = wallets[w % 5];
        if (keys.checkRetire(who) != 0) return;
        vm.prank(who);
        keys.retireKey();
    }

    function send(uint8 f, uint8 t) external {
        address from = wallets[f % 5];
        address to = wallets[t % 5];
        (uint32 v,,) = keys.status(to);
        uint256 bits = inbox.checkSend(from, to, v, kemPart.length, sealedPart.length, uint8(sealedPart[0]));
        vm.prank(from);
        if (bits != 0) {
            vm.expectRevert(abi.encodeWithSelector(QryptexInbox.SendRefused.selector, bits));
            inbox.send(to, v, kemPart, sealedPart);
            return;
        }
        uint256 id = inbox.send(to, v, kemPart, sealedPart);
        sends++;
        digestAt[id] = keccak256(abi.encodePacked(kemPart, sealedPart));
        fromAt[id] = from;
        if (!sentGhost[from]) {
            sentGhost[from] = true;
            distinctSenders++;
        }
    }

    function ack(uint8 w, uint256 id) external {
        if (inbox.noteCount() == 0) return;
        id = 1 + (id % inbox.noteCount());
        address who = wallets[w % 5];
        uint256 bits = inbox.checkAck(who, id);
        vm.prank(who);
        if (bits != 0) {
            vm.expectRevert(abi.encodeWithSelector(QryptexInbox.AckRefused.selector, bits));
            inbox.ack(id);
            return;
        }
        inbox.ack(id);
        acks++;
    }

    function setBlocked(uint8 r, uint8 s, bool on) external {
        vm.prank(wallets[r % 5]);
        inbox.setBlocked(wallets[s % 5], on);
    }

    function wallet(uint256 i) external view returns (address) {
        return wallets[i];
    }
}

contract QryptexInboxInvariantTest is Test {
    QryptexKeys keys;
    QryptexInbox inbox;
    QryptexActor actor;

    function setUp() public {
        keys = new QryptexKeys();
        inbox = new QryptexInbox(keys);
        string memory fx = vm.readFile("test/fixtures/keys.json");
        bytes[4] memory b = [
            vm.parseJsonBytes(fx, ".bundles.alice"),
            vm.parseJsonBytes(fx, ".bundles.bob"),
            vm.parseJsonBytes(fx, ".bundles.carol"),
            vm.parseJsonBytes(fx, ".bundles.bob-v2")
        ];
        actor = new QryptexActor(
            keys, inbox, b, vm.parseJsonBytes(fx, ".sealedNote.kemPart"), vm.parseJsonBytes(fx, ".sealedNote.sealed")
        );
        targetContract(address(actor));
    }

    function invariant_countsMatchGhosts() public view {
        assertEq(inbox.noteCount(), actor.sends());
        assertEq(inbox.ackCount(), actor.acks());
        assertEq(inbox.uniqueSenders(), actor.distinctSenders());
        assertLe(inbox.ackCount(), inbox.noteCount());
    }

    function invariant_inboxAndOutboxSumToNotes() public view {
        uint256 inSum;
        uint256 outSum;
        for (uint256 i = 0; i < 5; i++) {
            inSum += inbox.inboxCount(actor.wallet(i));
            outSum += inbox.outboxCount(actor.wallet(i));
        }
        assertEq(inSum, inbox.noteCount());
        assertEq(outSum, inbox.noteCount());
    }

    function invariant_notesNeverChange() public view {
        uint256 n = inbox.noteCount();
        for (uint256 id = 1; id <= n; id++) {
            QryptexInbox.Note memory note = inbox.note(id);
            assertEq(note.digest, actor.digestAt(id));
            assertEq(note.from, actor.fromAt(id));
        }
    }

    function invariant_atMostOneActiveVersion() public view {
        for (uint256 i = 0; i < 5; i++) {
            address w = actor.wallet(i);
            (uint32 v, bool active,) = keys.status(w);
            for (uint32 j = 1; j < v; j++) assertFalse(keys.isActive(w, j));
            if (v > 0) assertEq(keys.isActive(w, v), active);
        }
    }
}
