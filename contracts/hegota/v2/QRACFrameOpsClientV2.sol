// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {QRACProofAccountCoreV2} from "./QRACProofAccountCoreV2.sol";

/// @title The EIP-8141 / EIP-7851 instructions of a QRAC V2 account, through QRACFrameOpsV2 (DRAFT, planned for
///        hegota-devnet-1)
/// @notice QRACProofAccountCoreV2 with the instructions reached through QRACFrameOpsV2, a fixed Yul helper: TXPARAM and
///         HASCLAIM by STATICCALL (the claim goes in the calldata and the helper puts it in memory for HASCLAIM),
///         APPROVE and SETSELFDELEGATE by DELEGATECALL (so ADDRESS is this account, as both require).
/// @dev    The helper is immutable and fully trusted: code it runs through DELEGATECALL can approve for this account.
///         It has no storage, no calls and no owner (QRACFrameOpsV2.yul). Deploy it once per network with the opcode
///         numbers the client uses.
abstract contract QRACFrameOpsClientV2 is QRACProofAccountCoreV2 {
    address public immutable frameOps;

    uint256 private constant OP_TXPARAM = 0;
    uint256 private constant OP_HASCLAIM = 1;
    uint256 private constant OP_APPROVE = 2;
    uint256 private constant OP_SETSELFDELEGATE = 3;
    uint256 private constant TXPARAM_NONCE = 0x01;

    error BadFrameOps();
    error FrameOpFailed();

    constructor(address frameOps_) {
        if (frameOps_.code.length == 0) revert BadFrameOps();
        frameOps = frameOps_;
    }

    function _txNonce() internal view override returns (uint256) {
        (bool ok, bytes memory ret) = frameOps.staticcall(abi.encode(OP_TXPARAM, TXPARAM_NONCE));
        if (!ok || ret.length != 32) revert FrameOpFailed();
        return abi.decode(ret, (uint256));
    }

    function _hasClaim(address verifier, bytes memory claim) internal view override returns (bool) {
        (bool ok, bytes memory ret) = frameOps.staticcall(abi.encodePacked(OP_HASCLAIM, uint256(uint160(verifier)), claim));
        if (!ok || ret.length != 32) revert FrameOpFailed();
        return abi.decode(ret, (uint256)) == 1;
    }

    function _approve(uint256 scope) internal override {
        (bool ok,) = frameOps.delegatecall(abi.encode(OP_APPROVE, scope));
        if (!ok) revert FrameOpFailed();
    }

    /// SETSELFDELEGATE(delegate) of EIP-7851, for this account: it records the new ECDSA-disabled delegation, which
    /// the protocol writes when the current frame ends. It halts unless this account holds a delegation indicator.
    function _frameOpSetSelfDelegate(address delegate) internal {
        (bool ok,) = frameOps.delegatecall(abi.encode(OP_SETSELFDELEGATE, delegate));
        if (!ok) revert FrameOpFailed();
    }
}
