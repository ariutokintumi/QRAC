// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {QRACDelegateWalletCore} from "./QRACDelegateWalletCore.sol";
import {QRACFrameOpsClient} from "./QRACFrameOpsClient.sol";
import {QRACProofAccountCore} from "./QRACProofAccountCore.sol";

/// @title QRAC delegate wallet, network build for hegota-devnet-0 (EIP-8141 + EIP-7851; DRAFT, not deployed)
/// @notice Deploy once per network; every EOA that migrates delegates to this same contract. See
///         QRACDelegateWalletCore for the migration transaction and QRACFrameOpsClient for the instructions.
contract QRACDelegateWallet is QRACFrameOpsClient, QRACDelegateWalletCore {
    constructor(address lmsClaimVerifier_, address frameOps_)
        QRACProofAccountCore(lmsClaimVerifier_)
        QRACFrameOpsClient(frameOps_)
    {}

    /// QRACDelegateWalletCore's rule (both bases define receive): the locked implementation refuses ETH.
    receive() external payable override(QRACProofAccountCore, QRACDelegateWalletCore) onlyAccount {}

    function _accountCode() internal view virtual override returns (bytes memory) {
        return address(this).code;
    }

    function _setSelfDelegate(address delegate) internal override {
        _frameOpSetSelfDelegate(delegate);
    }
}
