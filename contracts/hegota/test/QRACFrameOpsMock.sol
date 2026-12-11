// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice TEST ONLY. Same calldata interface as QRACFrameOps.yul (op || arguments), with values the test sets, so the
///         network build QRACProofAccount runs on a local EVM. Op 2 runs through DELEGATECALL in the account: it only
///         emits Approved(scope) from the account's address, so a test can see that APPROVE was reached and with which
///         scope.
contract QRACFrameOpsMock {
    uint256 public nonce;
    bytes32 public sigHash;
    mapping(bytes32 => bool) public claims;

    event Approved(uint256 scope);

    function setTx(uint256 nonce_, bytes32 sigHash_) external {
        nonce = nonce_;
        sigHash = sigHash_;
    }

    function setClaim(address verifier, bytes32 key, bytes32 message, bool present) external {
        claims[keccak256(abi.encode(verifier, key, message))] = present;
    }

    fallback(bytes calldata data) external returns (bytes memory) {
        uint256 op = abi.decode(data[0:32], (uint256));
        if (op == 0) {
            require(data.length == 64);
            uint256 param = abi.decode(data[32:64], (uint256));
            if (param == 0x01) return abi.encode(nonce);
            if (param == 0x08) return abi.encode(sigHash);
            revert();
        }
        if (op == 1) {
            require(data.length == 128);
            (address verifier, bytes32 key, bytes32 message) = abi.decode(data[32:], (address, bytes32, bytes32));
            return abi.encode(claims[keccak256(abi.encode(verifier, key, message))] ? uint256(1) : uint256(0));
        }
        if (op == 2) {
            require(data.length == 64);
            emit Approved(abi.decode(data[32:64], (uint256)));
            return "";
        }
        revert();
    }
}
