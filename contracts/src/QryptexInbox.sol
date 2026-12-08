// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {QryptexKeys} from "./QryptexKeys.sol";

/// @title QryptexInbox
/// @notice Encrypted wallet-to-wallet notes on Robinhood Chain. The sender's browser seals a note to the
///         recipient's registered key (ML-KEM-768 + X25519, then AES-256-GCM) and calls send(). The contract stores
///         who, to whom, when, the key version, the size and a digest; the ciphertext itself is in the NoteSent log.
///         It cannot read notes and never checks the cryptography: it checks shapes, the recipient's active key
///         version, and the recipient's block list.
/// @dev    Metadata is public by design: sender, recipient, time, size and acknowledgements are visible to anyone.
///         No owner, no admin, no upgrade, no fee, not payable. Notes cannot be deleted or edited by anyone.
contract QryptexInbox {
    // ------------------------------------------------------------------ reasons (bit flags)
    uint256 public constant R_ZERO_RECIPIENT = 1 << 0;
    uint256 public constant R_NO_KEY = 1 << 1; // recipient never registered a key
    uint256 public constant R_KEY_RETIRED = 1 << 2; // recipient retired the current key
    uint256 public constant R_STALE_VERSION = 1 << 3; // note sealed to a version that is not the current one
    uint256 public constant R_BAD_KEM = 1 << 4; // KEM part is not 1120 bytes
    uint256 public constant R_BAD_SEALED = 1 << 5; // sealed part has a wrong size or format version
    uint256 public constant R_BLOCKED = 1 << 6; // recipient blocked this sender

    uint256 public constant R_NO_NOTE = 1 << 0;
    uint256 public constant R_NOT_RECIPIENT = 1 << 1;
    uint256 public constant R_ALREADY_ACKED = 1 << 2;

    uint256 public constant KEM_PART_BYTES = 1120; // ML-KEM-768 ciphertext (1088) || ephemeral X25519 key (32)
    uint256 public constant SEALED_HEADER_BYTES = 14; // version, flags, 12-byte nonce
    uint256 public constant TAG_BYTES = 16;
    uint256 public constant PAD_BLOCK = 64;
    uint256 public constant MIN_SEALED_BYTES = 94; // header + one padded block + tag
    uint256 public constant MAX_SEALED_BYTES = 4096;
    uint8 public constant FORMAT_VERSION = 1;

    QryptexKeys public immutable keys;

    struct Note {
        address from;
        uint40 sentAt;
        uint40 ackedAt;
        uint16 size; // KEM part + sealed part, bytes
        address to;
        uint64 chainBlock; // Robinhood Chain block of the NoteSent log
        uint32 keyVersion;
        bytes32 digest; // keccak256(kemPart || sealedPart), lets anyone check the log bytes
    }

    uint256 public noteCount;
    uint256 public ackCount;
    uint256 public uniqueSenders;

    mapping(uint256 => Note) private _notes;
    mapping(address => uint256[]) private _inbox;
    mapping(address => uint256[]) private _outbox;
    mapping(address => bool) public hasSent;
    mapping(address => mapping(address => bool)) public blocked; // recipient => sender => blocked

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
    event SenderBlocked(address indexed recipient, address indexed sender, bool isBlocked);

    error SendRefused(uint256 reasons);
    error AckRefused(uint256 reasons);

    constructor(QryptexKeys keys_) {
        keys = keys_;
    }

    // ------------------------------------------------------------------ writes

    function send(address to, uint32 keyVersion, bytes calldata kemPart, bytes calldata sealedPart)
        external
        returns (uint256 id)
    {
        uint256 bits = checkSend(msg.sender, to, keyVersion, kemPart.length, sealedPart.length, _version(sealedPart));
        if (bits != 0) revert SendRefused(bits);

        unchecked {
            id = ++noteCount;
        }
        bytes32 digest = keccak256(abi.encodePacked(kemPart, sealedPart));
        uint64 cb = keys.chainBlock();
        _notes[id] = Note({
            from: msg.sender,
            sentAt: uint40(block.timestamp),
            ackedAt: 0,
            size: uint16(kemPart.length + sealedPart.length),
            to: to,
            chainBlock: cb,
            keyVersion: keyVersion,
            digest: digest
        });
        _inbox[to].push(id);
        _outbox[msg.sender].push(id);
        if (!hasSent[msg.sender]) {
            hasSent[msg.sender] = true;
            unchecked {
                uniqueSenders += 1;
            }
        }
        emit NoteSent(id, msg.sender, to, keyVersion, cb, digest, kemPart, sealedPart);
    }

    /// @notice On-chain receipt by the recipient: "I received and opened note `id`". Once per note.
    function ack(uint256 id) external {
        uint256 bits = checkAck(msg.sender, id);
        if (bits != 0) revert AckRefused(bits);
        uint40 t = uint40(block.timestamp);
        _notes[id].ackedAt = t;
        unchecked {
            ackCount += 1;
        }
        emit NoteAcked(id, msg.sender, t);
    }

    /// @notice The caller (as a recipient) refuses or again accepts new notes from `sender`.
    function setBlocked(address sender, bool isBlocked) external {
        blocked[msg.sender][sender] = isBlocked;
        emit SenderBlocked(msg.sender, sender, isBlocked);
    }

    // ------------------------------------------------------------------ checks

    function _version(bytes calldata sealedPart) private pure returns (uint8) {
        return sealedPart.length == 0 ? 0 : uint8(sealedPart[0]);
    }

    /// @notice Same reason bits as send() would revert with, readable before signing.
    function checkSend(address from, address to, uint32 keyVersion, uint256 kemLen, uint256 sealedLen, uint8 formatVersion)
        public
        view
        returns (uint256 bits)
    {
        if (to == address(0)) {
            bits |= R_ZERO_RECIPIENT;
        } else {
            (uint32 current, bool active,) = keys.status(to);
            if (current == 0) bits |= R_NO_KEY;
            else if (!active) bits |= R_KEY_RETIRED;
            if (current != 0 && keyVersion != current) bits |= R_STALE_VERSION;
            if (blocked[to][from]) bits |= R_BLOCKED;
        }
        if (kemLen != KEM_PART_BYTES) bits |= R_BAD_KEM;
        if (
            sealedLen < MIN_SEALED_BYTES || sealedLen > MAX_SEALED_BYTES
                || (sealedLen - SEALED_HEADER_BYTES - TAG_BYTES) % PAD_BLOCK != 0 || formatVersion != FORMAT_VERSION
        ) bits |= R_BAD_SEALED;
    }

    function checkAck(address caller, uint256 id) public view returns (uint256 bits) {
        Note storage n = _notes[id];
        if (n.from == address(0)) return R_NO_NOTE;
        if (n.to != caller) bits |= R_NOT_RECIPIENT;
        if (n.ackedAt != 0) bits |= R_ALREADY_ACKED;
    }

    // ------------------------------------------------------------------ reads

    function note(uint256 id) external view returns (Note memory) {
        return _notes[id];
    }

    function inboxCount(address owner) external view returns (uint256) {
        return _inbox[owner].length;
    }

    function outboxCount(address owner) external view returns (uint256) {
        return _outbox[owner].length;
    }

    /// @notice Newest first: ids of notes received by `owner`, skipping `offset` newest, at most `limit`.
    function inboxPage(address owner, uint256 offset, uint256 limit) external view returns (uint256[] memory ids, Note[] memory notes) {
        return _page(_inbox[owner], offset, limit);
    }

    function outboxPage(address owner, uint256 offset, uint256 limit) external view returns (uint256[] memory ids, Note[] memory notes) {
        return _page(_outbox[owner], offset, limit);
    }

    /// @notice Newest notes of the whole inbox contract (metadata only).
    function latest(uint256 limit) external view returns (uint256[] memory ids, Note[] memory notes) {
        uint256 n = noteCount;
        if (limit > 100) limit = 100;
        if (limit > n) limit = n;
        ids = new uint256[](limit);
        notes = new Note[](limit);
        for (uint256 i = 0; i < limit; i++) {
            ids[i] = n - i;
            notes[i] = _notes[n - i];
        }
    }

    function stats() external view returns (uint256 notes, uint256 senders, uint256 acks, uint256 wallets, uint256 keyVersions) {
        return (noteCount, uniqueSenders, ackCount, keys.totalWallets(), keys.totalKeys());
    }

    function _page(uint256[] storage list, uint256 offset, uint256 limit)
        private
        view
        returns (uint256[] memory ids, Note[] memory notes)
    {
        uint256 len = list.length;
        if (limit > 100) limit = 100;
        if (offset >= len) return (new uint256[](0), new Note[](0));
        uint256 count = len - offset;
        if (count > limit) count = limit;
        ids = new uint256[](count);
        notes = new Note[](count);
        for (uint256 i = 0; i < count; i++) {
            uint256 id = list[len - 1 - offset - i];
            ids[i] = id;
            notes[i] = _notes[id];
        }
    }
}
