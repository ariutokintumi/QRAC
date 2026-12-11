// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {QRACDelegateWallet} from "../QRACDelegateWallet.sol";
import {QRACDelegateWalletCore} from "../QRACDelegateWalletCore.sol";
import {QRACProofAccountCore} from "../QRACProofAccountCore.sol";

/// @notice TEST ONLY. QRACDelegateWalletCore as if it were the code of a delegating account: the contract plays the
///         account (its storage is the account's, starting without a scheme) and stands in for the EIP-8141 opcodes,
///         the account's raw code (the delegation indicator a test sets) and SETSELFDELEGATE (recorded, not applied).
contract QRACDelegateWalletHarness is QRACDelegateWalletCore {
    uint256 public fakeNonce;
    bytes32 public fakeSigHash;
    mapping(bytes32 => bool) public fakeClaims;
    bytes public fakeCode;
    address public recordedDelegate;

    constructor(address verifier) QRACProofAccountCore(verifier) {
        _s().scheme = SCHEME_NONE; // an account that just delegated: nothing set up yet
    }

    function setTx(uint256 nonce, bytes32 sigHash) external {
        fakeNonce = nonce;
        fakeSigHash = sigHash;
    }

    function setClaim(address verifier, bytes32 key, bytes32 message, bool present) external {
        fakeClaims[keccak256(abi.encode(verifier, key, message))] = present;
    }

    function setCode(bytes calldata code) external {
        fakeCode = code;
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

    function _accountCode() internal view override returns (bytes memory) {
        return fakeCode;
    }

    function _setSelfDelegate(address delegate) internal override {
        recordedDelegate = delegate;
    }
}

/// @notice TEST ONLY. The network build with only two things replaced: its storage starts without a scheme (as an
///         account that just delegated), and its raw code is one a test sets. The opcodes go through the real
///         QRACFrameOpsClient calls to QRACFrameOpsMock.
contract QRACDelegateWalletNetworkHarness is QRACDelegateWallet {
    bytes public fakeCode;

    constructor(address verifier, address frameOps_) QRACDelegateWallet(verifier, frameOps_) {
        _s().scheme = SCHEME_NONE;
    }

    function setCode(bytes calldata code) external {
        fakeCode = code;
    }

    function selfCall(bytes calldata data) external {
        (bool ok, bytes memory ret) = address(this).call(data);
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
    }

    function _accountCode() internal view override returns (bytes memory) {
        return fakeCode;
    }
}
