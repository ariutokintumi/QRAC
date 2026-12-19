// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {QRACDelegateWalletCoreV2} from "./QRACDelegateWalletCoreV2.sol";
import {QRACFrameOpsClientV2} from "./QRACFrameOpsClientV2.sol";
import {QRACProofAccountCoreV2} from "./QRACProofAccountCoreV2.sol";

/// @title QRAC delegate wallet V2, network build (EIP-8141 as of EIPs master d2bd6d42 with PR 12932, + EIP-7851;
///        planned for hegota-devnet-1; DRAFT, not deployed)
/// @notice Deploy once per network; every EOA that migrates delegates to this same contract. See
///         QRACDelegateWalletCoreV2 for the migration transaction and QRACFrameOpsClientV2 for the instructions.
contract QRACDelegateWalletV2 is QRACFrameOpsClientV2, QRACDelegateWalletCoreV2 {
    constructor(address lmsClaimVerifier_, address frameOps_)
        QRACProofAccountCoreV2(lmsClaimVerifier_)
        QRACFrameOpsClientV2(frameOps_)
    {}

    /// QRACDelegateWalletCoreV2's rule (both bases define receive): the locked implementation refuses ETH.
    receive() external payable override(QRACProofAccountCoreV2, QRACDelegateWalletCoreV2) onlyAccount notSelfBeforeSetUp {}

    function _accountCode() internal view virtual override returns (bytes memory) {
        return address(this).code;
    }

    function _setSelfDelegate(address delegate) internal override {
        _frameOpSetSelfDelegate(delegate);
    }
}
