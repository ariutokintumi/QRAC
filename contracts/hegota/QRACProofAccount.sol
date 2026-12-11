// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {QRACFrameOpsClient} from "./QRACFrameOpsClient.sol";
import {QRACProofAccountCore} from "./QRACProofAccountCore.sol";

/// @title QRAC proof account, network build for hegota-devnet-0 (EIP-8141 with PROOF frames; DRAFT, not deployed)
/// @notice A new account at its own address: QRACProofAccountCore with the EIP-8141 instructions reached through
///         QRACFrameOps (see QRACFrameOpsClient). The constructor installs the first LMS key tree, starting at nonce 0.
///         An existing EOA that wants to keep its address delegates to QRACDelegateWallet instead (EIP-7851).
contract QRACProofAccount is QRACFrameOpsClient {
    constructor(address lmsClaimVerifier_, address frameOps_, bytes memory initialLmsPublicKey)
        QRACProofAccountCore(lmsClaimVerifier_)
        QRACFrameOpsClient(frameOps_)
    {
        _checkNewTree(initialLmsPublicKey);
        _install(initialLmsPublicKey, 0);
    }
}
