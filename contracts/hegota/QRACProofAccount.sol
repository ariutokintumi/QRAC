// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {QRACFrameOpsClient} from "./QRACFrameOpsClient.sol";
import {QRACProofAccountCore} from "./QRACProofAccountCore.sol";

/// @title QRAC proof account, network build for hegota-devnet-0 (EIP-8141 with PROOF frames; DRAFT, not deployed)
/// @notice A new account at its own address: QRACProofAccountCore with the EIP-8141 instructions reached through
///         QRACFrameOps (see QRACFrameOpsClient). The constructor installs the first key: an LMS key tree (56 bytes),
///         or a leanSPHINCS key given by its claim key (32 bytes: keccak256 of the 36-byte public key), whose protocol
///         claim fits the public mempool's validation limit where an LMS claim does not. Either starts at nonce 0.
///         An existing EOA that wants to keep its address delegates to QRACDelegateWallet instead (EIP-7851).
contract QRACProofAccount is QRACFrameOpsClient {
    constructor(address lmsClaimVerifier_, address frameOps_, bytes memory initialPublicKey)
        QRACProofAccountCore(lmsClaimVerifier_)
        QRACFrameOpsClient(frameOps_)
    {
        if (initialPublicKey.length == 32) {
            _installLean(bytes32(initialPublicKey), 0);
        } else {
            _checkNewTree(initialPublicKey);
            _install(initialPublicKey, 0);
        }
    }
}
