// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {QryptexKeyCheck} from "./QryptexKeyCheck.sol";
import {QryptexBlob} from "./QryptexBlob.sol";

/// @title QryptexKeys
/// @notice Public key registry for Qryptex notes on Robinhood Chain. A wallet publishes one key bundle
///         (ML-KEM-768 public key || X25519 public key, 1216 bytes) so anyone can encrypt notes to it.
///         Rotation adds a new version; old versions stay readable forever so notes sealed to them can
///         still be opened with the old secret key. Retiring stops new notes until the next rotation.
/// @dev    No owner, no admin, no upgrade, no fee, not payable. Only a wallet can change its own entry.
///         Private keys never touch the chain: the browser makes them and keeps them encrypted locally.
contract QryptexKeys {
    // ------------------------------------------------------------------ reasons (bit flags)
    uint256 public constant R_BAD_LENGTH = 1 << 0; // bundle is not 1216 bytes
    uint256 public constant R_BAD_MLKEM = 1 << 1; // ML-KEM-768 key fails the FIPS 203 modulus check
    uint256 public constant R_ZERO_X25519 = 1 << 2; // X25519 half is all zero
    uint256 public constant R_ALREADY_REGISTERED = 1 << 3; // registerKey on a wallet that has a key (use rotateKey)
    uint256 public constant R_NOT_REGISTERED = 1 << 4; // rotateKey / retireKey before any registration
    uint256 public constant R_SAME_KEY = 1 << 5; // rotateKey with the bundle that is already current
    uint256 public constant R_NOT_ACTIVE = 1 << 6; // retireKey when the current key is already retired

    uint256 public constant BUNDLE_BYTES = 1216;

    struct KeyRecord {
        address blob; // QryptexBlob pointer holding the 1216-byte bundle
        uint40 registeredAt; // block timestamp
        uint56 chainBlock; // Robinhood Chain block number (ArbSys); packs with blob + registeredAt into one slot
        bytes32 keyHash; // keccak256(bundle)
    }

    struct Status {
        uint32 current; // current version (0 = never registered)
        bool retired; // current version no longer accepts notes
        uint40 retiredAt;
    }

    mapping(address => Status) private _status;
    mapping(address => mapping(uint32 => KeyRecord)) private _keys;

    uint256 public totalWallets; // wallets that registered at least once
    uint256 public totalKeys; // every version ever published

    event KeyPublished(
        address indexed owner, uint32 indexed version, bytes32 keyHash, address blob, uint64 chainBlock, bool rotation
    );
    event KeyRetired(address indexed owner, uint32 indexed version, uint64 chainBlock);

    error KeyRefused(uint256 reasons);

    // ------------------------------------------------------------------ writes

    /// @notice First key for the calling wallet. Version 1.
    function registerKey(bytes calldata bundle) external returns (uint32 version) {
        uint256 bits = checkRegister(msg.sender, bundle);
        if (bits != 0) revert KeyRefused(bits);
        unchecked {
            totalWallets += 1;
        }
        version = _publish(bundle, false);
    }

    /// @notice New key version for the calling wallet. The previous versions stay readable.
    function rotateKey(bytes calldata bundle) external returns (uint32 version) {
        uint256 bits = checkRotate(msg.sender, bundle);
        if (bits != 0) revert KeyRefused(bits);
        version = _publish(bundle, true);
    }

    /// @notice Stop accepting new notes to the current key (for example after a lost device). Rotate to resume.
    function retireKey() external {
        uint256 bits = checkRetire(msg.sender);
        if (bits != 0) revert KeyRefused(bits);
        Status storage s = _status[msg.sender];
        s.retired = true;
        s.retiredAt = uint40(block.timestamp);
        emit KeyRetired(msg.sender, s.current, chainBlock());
    }

    function _publish(bytes calldata bundle, bool rotation) private returns (uint32 version) {
        Status storage s = _status[msg.sender];
        version = s.current + 1;
        address blob = QryptexBlob.write(bundle);
        bytes32 h = keccak256(bundle);
        uint64 cb = chainBlock();
        _keys[msg.sender][version] = KeyRecord(blob, uint40(block.timestamp), uint56(cb), h);
        s.current = version;
        s.retired = false;
        s.retiredAt = 0;
        unchecked {
            totalKeys += 1;
        }
        emit KeyPublished(msg.sender, version, h, blob, cb, rotation);
    }

    // ------------------------------------------------------------------ checks (same bits as the reverts)

    function checkBundle(bytes calldata bundle) public pure returns (uint256 bits) {
        if (bundle.length != BUNDLE_BYTES) return R_BAD_LENGTH;
        if (!QryptexKeyCheck.mlkemModulusOk(bundle)) bits |= R_BAD_MLKEM;
        if (QryptexKeyCheck.x25519Zero(bundle)) bits |= R_ZERO_X25519;
    }

    function checkRegister(address owner, bytes calldata bundle) public view returns (uint256 bits) {
        bits = checkBundle(bundle);
        if (_status[owner].current != 0) bits |= R_ALREADY_REGISTERED;
    }

    function checkRotate(address owner, bytes calldata bundle) public view returns (uint256 bits) {
        bits = checkBundle(bundle);
        Status storage s = _status[owner];
        if (s.current == 0) {
            bits |= R_NOT_REGISTERED;
        } else if (bundle.length == BUNDLE_BYTES && _keys[owner][s.current].keyHash == keccak256(bundle)) {
            bits |= R_SAME_KEY;
        }
    }

    function checkRetire(address owner) public view returns (uint256 bits) {
        Status storage s = _status[owner];
        if (s.current == 0) return R_NOT_REGISTERED;
        if (s.retired) bits |= R_NOT_ACTIVE;
    }

    // ------------------------------------------------------------------ reads

    /// @return version current version (0 = none), active false when none or retired.
    function status(address owner) external view returns (uint32 version, bool active, uint40 retiredAt) {
        Status storage s = _status[owner];
        return (s.current, s.current != 0 && !s.retired, s.retiredAt);
    }

    /// @notice True only for the wallet's current, not retired version. QryptexInbox accepts notes to this one only.
    function isActive(address owner, uint32 version) external view returns (bool) {
        Status storage s = _status[owner];
        return version != 0 && version == s.current && !s.retired;
    }

    function keyRecord(address owner, uint32 version) external view returns (KeyRecord memory) {
        return _keys[owner][version];
    }

    /// @notice The 1216-byte bundle of a version (empty if it does not exist).
    function keyBundle(address owner, uint32 version) public view returns (bytes memory) {
        address blob = _keys[owner][version].blob;
        if (blob == address(0)) return "";
        return QryptexBlob.read(blob);
    }

    /// @notice One call for lookups: status plus the current bundle and its record.
    function currentKey(address owner)
        external
        view
        returns (uint32 version, bool active, bytes32 keyHash, uint40 registeredAt, uint64 publishedBlock, bytes memory bundle)
    {
        Status storage s = _status[owner];
        version = s.current;
        if (version == 0) return (0, false, bytes32(0), 0, 0, "");
        KeyRecord storage k = _keys[owner][version];
        return (version, !s.retired, k.keyHash, k.registeredAt, k.chainBlock, keyBundle(owner, version));
    }

    /// @notice The chain's own block number. On Robinhood Chain (Arbitrum Orbit) block.number inside a contract is the
    ///         parent chain's, so ArbSys.arbBlockNumber() is asked first; where ArbSys is absent (local tests) block.number.
    function chainBlock() public view returns (uint64) {
        (bool ok, bytes memory ret) = address(100).staticcall{gas: 30_000}(abi.encodeWithSelector(0xa3b1b31d));
        if (ok && ret.length == 32) return uint64(abi.decode(ret, (uint256)));
        return uint64(block.number);
    }
}
