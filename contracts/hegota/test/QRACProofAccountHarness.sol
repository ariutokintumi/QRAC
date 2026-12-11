// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {QRACProofAccountCore} from "../QRACProofAccountCore.sol";

/// @notice TEST ONLY. Stands in for the EIP-8141 opcodes so the account logic can run on a local EVM: the test sets the
///         transaction nonce, the signature hash and which claims the "PROOF frames" proved.
contract QRACProofAccountHarness is QRACProofAccountCore {
    uint256 public fakeNonce;
    bytes32 public fakeSigHash;
    mapping(bytes32 => bool) public fakeClaims;

    constructor(address verifier, bytes memory pk) QRACProofAccountCore(verifier) {
        _checkNewTree(pk);
        _install(pk, 0);
    }

    function setTx(uint256 nonce, bytes32 sigHash) external {
        fakeNonce = nonce;
        fakeSigHash = sigHash;
    }

    function setClaim(address verifier, bytes32 key, bytes32 message, bool present) external {
        fakeClaims[keccak256(abi.encode(verifier, key, message))] = present;
    }

    /// A SENDER frame of the account calling itself.
    function selfCall(bytes calldata data) external {
        (bool ok, bytes memory ret) = address(this).call(data);
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
    }

    function _txNonce() internal view override returns (uint256) {
        return fakeNonce;
    }

    function _sigHash() internal view override returns (bytes32) {
        return fakeSigHash;
    }

    function _hasClaim(address verifier, bytes32 key, bytes32 message) internal view override returns (bool) {
        return fakeClaims[keccak256(abi.encode(verifier, key, message))];
    }

    function _approve(uint256) internal override {}
}
