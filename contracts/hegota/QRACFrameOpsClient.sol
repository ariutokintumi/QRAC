// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {QRACProofAccountCore} from "./QRACProofAccountCore.sol";

/// @title The EIP-8141 / EIP-7851 instructions of a QRAC account, through QRACFrameOps (DRAFT, hegota-devnet-0)
/// @notice QRACProofAccountCore with the instructions reached through QRACFrameOps, a fixed Yul helper: TXPARAM and
///         HASCLAIM by STATICCALL, APPROVE and SETSELFDELEGATE by DELEGATECALL (so ADDRESS is this account, as both
///         require). The spec's own canonical paymaster runs its pay path the same way, since solc cannot emit these
///         instructions; the public mempool allows helper contracts during validation, DELEGATECALL included.
/// @dev    The helper is immutable and fully trusted: code it runs through DELEGATECALL can approve for this account.
///         It has no storage, no calls and no owner (contracts/hegota/QRACFrameOps.yul). Deploy it once per network
///         with the opcode numbers the client uses.
abstract contract QRACFrameOpsClient is QRACProofAccountCore {
    address public immutable frameOps;

    uint256 private constant OP_TXPARAM = 0;
    uint256 private constant OP_HASCLAIM = 1;
    uint256 private constant OP_APPROVE = 2;
    uint256 private constant OP_SETSELFDELEGATE = 3;
    uint256 private constant TXPARAM_NONCE = 0x01;
    uint256 private constant TXPARAM_SIG_HASH = 0x08;

    error BadFrameOps();
    error FrameOpFailed();

    constructor(address frameOps_) {
        if (frameOps_.code.length == 0) revert BadFrameOps();
        frameOps = frameOps_;
    }

    function _txNonce() internal view override returns (uint256) {
        return _txParam(TXPARAM_NONCE);
    }

    function _sigHash() internal view override returns (bytes32) {
        return bytes32(_txParam(TXPARAM_SIG_HASH));
    }

    function _hasClaim(address verifier, bytes32 key, bytes32 message) internal view override returns (bool) {
        (bool ok, bytes memory ret) = frameOps.staticcall(abi.encode(OP_HASCLAIM, verifier, key, message));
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

    function _txParam(uint256 param) private view returns (uint256) {
        (bool ok, bytes memory ret) = frameOps.staticcall(abi.encode(OP_TXPARAM, param));
        if (!ok || ret.length != 32) revert FrameOpFailed();
        return abi.decode(ret, (uint256));
    }
}
