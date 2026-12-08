// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title QryptexBlob
/// @notice Keeps a byte string as the runtime code of a tiny contract so it can be read back with one
///         EXTCODECOPY (cheaper than 38 storage slots for a 1216-byte key). The code starts with a STOP byte
///         so calling the data contract does nothing.
library QryptexBlob {
    error BlobWriteFailed();

    function write(bytes memory data) internal returns (address pointer) {
        // init code: PUSH2 size, DUP1, PUSH1 0x0a, RETURNDATASIZE, CODECOPY, RETURNDATASIZE, RETURN, then 0x00 || data
        bytes memory init = abi.encodePacked(hex"61", uint16(data.length + 1), hex"80600a3d393df300", data);
        assembly ("memory-safe") {
            pointer := create(0, add(init, 0x20), mload(init))
        }
        if (pointer == address(0)) revert BlobWriteFailed();
    }

    function read(address pointer) internal view returns (bytes memory data) {
        uint256 size = pointer.code.length;
        if (size <= 1) return data;
        data = new bytes(size - 1);
        assembly ("memory-safe") {
            extcodecopy(pointer, add(data, 0x20), 1, sub(size, 1))
        }
    }
}
