// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

import {Test} from "forge-std/Test.sol";
import {CoinbaseSmartWallet} from "smart-wallet/CoinbaseSmartWallet.sol";
import {MultiOwnable} from "smart-wallet/MultiOwnable.sol";
import {MagicSpend} from "magic-spend/MagicSpend.sol";
import {SpendPermissionManager} from "../src/SpendPermissionManager.sol";
import {PublicERC6492Validator} from "../src/PublicERC6492Validator.sol";
import {PolicyManager} from "../src/policies/PolicyManager.sol";
import {MorphoLendPolicy} from "../src/policies/MorphoLendPolicy.sol";
import {SingleExecutorPolicy} from "../src/policies/SingleExecutorPolicy.sol";
import {RecoverySigner} from "../src/recovery/RecoverySigner.sol";
import {RecoverySignerFactory} from "../src/recovery/RecoverySignerFactory.sol";
import {MiniProxy, MockERC20, MockVault} from "./Mocks.sol";

/// @notice Topic-23 application test: Coinbase RecoverySigner x Smart Wallet
///         recovery composition. Classes pass 2 + AA/agent composition passes
///         did not execute: post-recovery survival of standing delegated
///         authority (spend permissions, policies, allowances), defang races
///         in both orderings, sequential-nonce wedge surface, nested
///         smart-account guardians (validation-time binding, two-level
///         recovery), guardian re-recovery window, manager-removal vs
///         revocation semantics. Deployed exact-match sources only.
contract RecoveryCompositionTest is Test {
    uint256 internal constant T0 = 1_700_000_000;
    uint256 internal constant FUND = 1_000_000;

    uint256 internal oldPk = 0x01D0;
    uint256 internal newPk = 0x9E00;
    uint256 internal guardianPk = 0x6A11D;
    uint256 internal attackerPk = 0xBAD;
    uint256 internal g1Pk = 0x6111;
    uint256 internal g2Pk = 0x6222;
    uint256 internal g3Pk = 0x6333;
    uint256 internal gkPk = 0x6B00;

    address internal oldOwner;
    address internal newOwner;
    address internal guardian;
    address internal attacker;
    address internal admin = address(0xAD1117);

    PublicERC6492Validator internal validator;
    MagicSpend internal magicSpend;
    SpendPermissionManager internal spm;
    PolicyManager internal pm;
    MorphoLendPolicy internal lend;
    RecoverySignerFactory internal factory;
    CoinbaseSmartWallet internal wallet;
    RecoverySigner internal signer;
    MockERC20 internal token;
    MockVault internal vault;

    // owner indices in `wallet`: 0 oldOwner, 1 signer clone, 2 spm, 3 pm; new owners append.
    uint256 internal constant IDX_OLD = 0;
    uint256 internal constant IDX_SIGNER = 1;
    uint256 internal constant IDX_SPM = 2;
    uint256 internal constant IDX_PM = 3;

    function setUp() public {
        vm.warp(T0);
        oldOwner = vm.addr(oldPk);
        newOwner = vm.addr(newPk);
        guardian = vm.addr(guardianPk);
        attacker = vm.addr(attackerPk);

        vm.etch(0x0000bc370E4DC924F427d84e2f4B9Ec81626ba7E, hex"36383d373d3d6020515160208051013d3d515af160203851516084018038385101606037303452813582523838523490601c34355afa34513060e01b141634f3");
        validator = new PublicERC6492Validator();
        magicSpend = new MagicSpend(oldOwner, 10);
        spm = new SpendPermissionManager(validator, address(magicSpend));
        pm = new PolicyManager(validator);
        token = new MockERC20();
        vault = new MockVault(token);
        lend = new MorphoLendPolicy(address(pm), admin);

        RecoverySigner impl = new RecoverySigner();
        factory = new RecoverySignerFactory(impl);
        address predicted = factory.getRecoverySignerAddress(guardian);

        CoinbaseSmartWallet wimpl = new CoinbaseSmartWallet();
        bytes[] memory owners = new bytes[](4);
        owners[0] = abi.encode(oldOwner);
        owners[1] = abi.encode(predicted);
        owners[2] = abi.encode(address(spm));
        owners[3] = abi.encode(address(pm));
        MiniProxy proxy = new MiniProxy(
            address(wimpl), abi.encodeWithSelector(CoinbaseSmartWallet.initialize.selector, owners)
        );
        wallet = CoinbaseSmartWallet(payable(address(proxy)));

        bytes memory gsig = _factorySig(address(wallet), guardianPk, factory);
        address deployed = factory.createRecoverySigner(MultiOwnable(address(wallet)), guardian, gsig);
        signer = RecoverySigner(deployed);
        assertEq(deployed, predicted);

        token.mint(address(wallet), FUND);
        vm.deal(address(wallet), 10 ether);
    }

    // ---------- helpers ----------

    function _sign(uint256 key, bytes32 digest) internal returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _domainSep(string memory name, address verifying) internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes(name)),
                keccak256(bytes("1")),
                block.chainid,
                verifying
            )
        );
    }

    function _factorySig(address account, uint256 key, RecoverySignerFactory f) internal returns (bytes memory) {
        bytes32 structHash = keccak256(abi.encode(keccak256("RecoverySignerFactory(address account)"), account));
        bytes32 digest = keccak256(
            abi.encodePacked("\x19\x01", _domainSep("Coinbase Smart Wallet Recovery Signer Factory", address(f)), structHash)
        );
        return _sign(key, digest);
    }

    function _actionSig(RecoverySigner s, bytes4 selector, bytes memory data, uint256 nonce, uint256 key)
        internal
        returns (bytes memory)
    {
        return _sign(key, s.hashStruct(selector, data, nonce));
    }

    function _guardianAdd(RecoverySigner s, address who, uint256 key) internal {
        uint256 n = s.nextNonce();
        bytes memory sig = _actionSig(s, MultiOwnable.addOwnerAddress.selector, abi.encode(who), n, key);
        s.addOwnerAddress(who, n, sig);
    }

    function _guardianRemove(RecoverySigner s, uint256 idx, bytes memory ownerBytes, uint256 key) internal {
        uint256 n = s.nextNonce();
        bytes memory sig = _actionSig(s, MultiOwnable.removeOwnerAtIndex.selector, abi.encode(idx, ownerBytes), n, key);
        s.removeOwnerAtIndex(idx, ownerBytes, n, sig);
    }

    /// @dev Standard 2-action recovery: add new owner, remove old owner.
    function _recover() internal {
        _guardianAdd(signer, newOwner, guardianPk);
        _guardianRemove(signer, IDX_OLD, abi.encode(oldOwner), guardianPk);
    }

    function _batchAs(address who, address target, bytes memory data) internal {
        CoinbaseSmartWallet.Call[] memory calls = new CoinbaseSmartWallet.Call[](1);
        calls[0] = CoinbaseSmartWallet.Call({target: target, value: 0, data: data});
        vm.prank(who);
        wallet.executeBatch(calls);
    }

    function _perm(address spender, uint160 allowance, uint48 period, uint256 salt)
        internal
        view
        returns (SpendPermissionManager.SpendPermission memory)
    {
        return SpendPermissionManager.SpendPermission({
            account: address(wallet),
            spender: spender,
            token: address(token),
            allowance: allowance,
            period: period,
            start: uint48(T0),
            end: uint48(T0) + 100_000,
            salt: salt,
            extraData: ""
        });
    }

    function _approvePerm(SpendPermissionManager.SpendPermission memory p) internal {
        _batchAs(oldOwner, address(spm), abi.encodeWithSelector(SpendPermissionManager.approve.selector, p));
    }

    function _spend(SpendPermissionManager.SpendPermission memory p, uint160 value) internal {
        vm.prank(p.spender);
        spm.spend(p, value);
    }

    function _lendConfig(address executor, uint160 allowance, uint40 period) internal view returns (bytes memory) {
        bytes memory specific = abi.encode(
            MorphoLendPolicy.LendPolicyConfig({
                vault: address(vault),
                depositLimit: MorphoLendPolicy.DepositLimitConfig({allowance: allowance, period: period})
            })
        );
        return abi.encode(executor, specific);
    }

    function _binding(bytes memory config, uint256 salt) internal view returns (PolicyManager.PolicyBinding memory) {
        return PolicyManager.PolicyBinding({
            account: address(wallet),
            policy: address(lend),
            policyConfig: config,
            validAfter: 0,
            validUntil: 0,
            salt: salt
        });
    }

    function _install(bytes memory config, uint256 salt) internal returns (bytes32) {
        PolicyManager.PolicyBinding memory b = _binding(config, salt);
        _batchAs(oldOwner, address(pm), abi.encodeWithSelector(PolicyManager.install.selector, b));
        return pm.getPolicyId(b);
    }

    function _intent(bytes32 policyId, bytes memory config, uint256 amount, uint256 nonce, uint256 key)
        internal
        returns (bytes memory)
    {
        bytes memory actionData = abi.encode(MorphoLendPolicy.LendData({depositAssets: amount}));
        uint256 deadline = block.timestamp + 3600;
        bytes32 dataHash = keccak256(
            abi.encode(
                keccak256("ExecutionData(bytes actionData,uint256 nonce,uint256 deadline)"),
                keccak256(actionData),
                nonce,
                deadline
            )
        );
        bytes32 structHash = keccak256(
            abi.encode(
                keccak256(
                    "Execution(bytes32 policyId,address account,bytes32 policyConfigHash,ExecutionData executionData)"
                    "ExecutionData(bytes actionData,uint256 nonce,uint256 deadline)"
                ),
                policyId,
                address(wallet),
                keccak256(config),
                dataHash
            )
        );
        bytes32 domainSep = _domainSep("Morpho Lend Policy", address(lend));
        bytes memory sig = _sign(key, keccak256(abi.encodePacked("\x19\x01", domainSep, structHash)));
        return abi.encode(
            SingleExecutorPolicy.SingleExecutorExecutionData({nonce: nonce, deadline: deadline, signature: sig}),
            actionData
        );
    }

    function _lendExec(bytes32 policyId, bytes memory config, uint256 amount, uint256 nonce, uint256 key) internal {
        pm.execute(address(lend), policyId, config, _intent(policyId, config, amount, nonce, key));
    }

    function _wrapper(uint256 idx, bytes memory inner) internal pure returns (bytes memory) {
        return abi.encode(CoinbaseSmartWallet.SignatureWrapper({ownerIndex: idx, signatureData: inner}));
    }

    // ---------- Cell 1: SPM spend permission survives recovery ----------

    function test_survival_spmSpendAfterRecovery() public {
        SpendPermissionManager.SpendPermission memory p = _perm(attacker, 100, 3600, 1);
        _approvePerm(p);

        _recover();
        assertFalse(wallet.isOwnerAddress(oldOwner), "old owner removed");
        assertTrue(wallet.isOwnerAddress(newOwner), "new owner added");

        // Attacker spends the full allowance in period 1, after recovery.
        _spend(p, 100);
        assertEq(token.balanceOf(attacker), 100, "period-1 extraction post-recovery");

        // And again in period 2: survival is per-period repeatable.
        vm.warp(T0 + 3600);
        _spend(p, 100);
        assertEq(token.balanceOf(attacker), 200, "period-2 extraction post-recovery");

        // New owner revokes: one tx, extraction stops permanently.
        _batchAs(newOwner, address(spm), abi.encodeWithSelector(SpendPermissionManager.revoke.selector, p));
        vm.warp(T0 + 7200);
        vm.prank(attacker);
        vm.expectRevert();
        spm.spend(p, 1);
        assertEq(token.balanceOf(attacker), 200, "no extraction after revoke");
    }

    // ---------- Cell 2: policy execution survives recovery ----------

    function test_survival_policyAfterRecovery() public {
        bytes memory config = _lendConfig(attacker, 200, 3600);
        bytes32 pid = _install(config, 7);

        _recover();

        // Attacker (executor) deposits 200 of wallet funds post-recovery.
        _lendExec(pid, config, 200, 1, attackerPk);
        assertEq(vault.sharesOf(address(wallet)), 200, "period-1 policy deposit post-recovery");

        vm.warp(T0 + 3600);
        _lendExec(pid, config, 200, 2, attackerPk);
        assertEq(vault.sharesOf(address(wallet)), 400, "period-2 policy deposit post-recovery");

        // New owner uninstalls: execution dies.
        PolicyManager.UninstallPayload memory payload = PolicyManager.UninstallPayload({
            binding: _binding(config, 7),
            policy: address(lend),
            policyId: pid,
            policyConfig: config,
            uninstallData: ""
        });
        _batchAs(newOwner, address(pm), abi.encodeWithSelector(PolicyManager.uninstall.selector, payload));
        vm.expectRevert();
        _lendExec(pid, config, 1, 3, attackerPk);
    }

    // ---------- Cell 3: allowance survives; old owner authority dies ----------

    function test_survival_allowance_oldOwnerDeath() public {
        // Pre-recovery: ERC20 allowance to attacker; unsubmitted SPM approval sig by old owner.
        _batchAs(
            oldOwner,
            address(token),
            abi.encodeWithSelector(MockERC20.approve.selector, attacker, 500)
        );
        SpendPermissionManager.SpendPermission memory p2 = _perm(attacker, 50, 3600, 2);
        bytes memory approvalSig =
            _wrapper(IDX_OLD, _sign(oldPk, wallet.replaySafeHash(spm.getHash(p2))));
        // Control: a second permission signed AND submitted pre-recovery approves fine.
        SpendPermissionManager.SpendPermission memory p3 = _perm(attacker, 50, 3600, 3);
        bytes memory approvalSig3 =
            _wrapper(IDX_OLD, _sign(oldPk, wallet.replaySafeHash(spm.getHash(p3))));
        assertTrue(spm.approveWithSignature(p3, approvalSig3), "pre-recovery approval control");

        _recover();

        // Allowance: standard EVM persistence (recorded, killed as documented).
        vm.prank(attacker);
        token.transferFrom(address(wallet), attacker, 500);
        assertEq(token.balanceOf(attacker), 500, "allowance extraction post-recovery");

        // Old owner direct execution: dead.
        CoinbaseSmartWallet.Call[] memory calls = new CoinbaseSmartWallet.Call[](1);
        calls[0] = CoinbaseSmartWallet.Call({
            target: address(token),
            value: 0,
            data: abi.encodeWithSelector(MockERC20.transfer.selector, attacker, 1)
        });
        vm.prank(oldOwner);
        vm.expectRevert();
        wallet.executeBatch(calls);

        // Old owner ERC-1271: dead. The deleted owner slot makes CSW revert
        // InvalidOwnerBytesLength rather than return 0xffffffff (failure-semantics
        // note: SignatureCheckerLib consumers treat the failed staticcall as invalid).
        bytes32 probe = keccak256("probe");
        bytes memory deadSig = _wrapper(IDX_OLD, _sign(oldPk, wallet.replaySafeHash(probe)));
        vm.expectRevert();
        wallet.isValidSignature(probe, deadSig);

        // Unsubmitted approval signature by old owner: dies at rotation (validation-time binding).
        vm.expectRevert();
        spm.approveWithSignature(p2, approvalSig);

        // The pre-approved p3 is a survivor like cell 1.
        _spend(p3, 50);
        assertEq(token.balanceOf(attacker), 550, "pre-approved permission survives");
    }

    // ---------- Cell 4: manager removal is not revocation ----------

    function test_managerRemovalIsNotRevocation() public {
        SpendPermissionManager.SpendPermission memory p = _perm(attacker, 100, 3600, 4);
        _approvePerm(p);
        _recover();

        // New owner removes SPM as owner: spends die (SPM cannot execute).
        _batchAs(
            newOwner,
            address(wallet),
            abi.encodeWithSelector(MultiOwnable.removeOwnerAtIndex.selector, IDX_SPM, abi.encode(address(spm)))
        );
        vm.prank(attacker);
        vm.expectRevert();
        spm.spend(p, 100);

        // Re-adding SPM resurrects the permission: removal was not revocation.
        _batchAs(
            newOwner,
            address(wallet),
            abi.encodeWithSelector(MultiOwnable.addOwnerAddress.selector, address(spm))
        );
        _spend(p, 100);
        assertEq(token.balanceOf(attacker), 100, "resurrected after manager re-add");

        // Revocation is permanent across manager removal/re-add.
        // (Re-added SPM sits at index 5: recovery appended newOwner at 4, SPM re-add appended at 5.)
        _batchAs(newOwner, address(spm), abi.encodeWithSelector(SpendPermissionManager.revoke.selector, p));
        _batchAs(
            newOwner,
            address(wallet),
            abi.encodeWithSelector(MultiOwnable.removeOwnerAtIndex.selector, 5, abi.encode(address(spm)))
        );
        _batchAs(
            newOwner,
            address(wallet),
            abi.encodeWithSelector(MultiOwnable.addOwnerAddress.selector, address(spm))
        );
        vm.prank(attacker);
        vm.expectRevert();
        spm.spend(p, 1);
    }

    // ---------- Cell 5: defang race, both orderings ----------

    function test_defangRace_attackerFirst() public {
        // Attacker holds the old owner key. Guardian has signed add(newOwner) at nonce 0.
        bytes memory addSig = _actionSig(
            signer, MultiOwnable.addOwnerAddress.selector, abi.encode(newOwner), 0, guardianPk
        );
        // Attacker defangs first: removes the signer clone as owner.
        _batchAs(
            oldOwner,
            address(wallet),
            abi.encodeWithSelector(MultiOwnable.removeOwnerAtIndex.selector, IDX_SIGNER, abi.encode(address(signer)))
        );
        // Guardian relay now reverts at the wallet call; recovery is dead.
        vm.expectRevert();
        signer.addOwnerAddress(newOwner, 0, addSig);
        assertEq(signer.nextNonce(), 0, "nonce unconsumed after defang");
        // Attacker drains.
        _batchAs(
            oldOwner,
            address(token),
            abi.encodeWithSelector(MockERC20.transfer.selector, attacker, 1000)
        );
        assertEq(token.balanceOf(attacker), 1000, "attacker drained after defang");
    }

    function test_defangRace_guardianFirst() public {
        SpendPermissionManager.SpendPermission memory p = _perm(attacker, 100, 3600, 5);
        _approvePerm(p);
        // Guardian recovery lands first.
        _recover();
        // Attacker's defang/drain attempts now revert: old key is no longer an owner.
        CoinbaseSmartWallet.Call[] memory calls = new CoinbaseSmartWallet.Call[](1);
        calls[0] = CoinbaseSmartWallet.Call({
            target: address(wallet),
            value: 0,
            data: abi.encodeWithSelector(
                MultiOwnable.removeOwnerAtIndex.selector, IDX_SIGNER, abi.encode(address(signer))
            )
        });
        vm.prank(oldOwner);
        vm.expectRevert();
        wallet.executeBatch(calls);
        // But the pre-granted spend permission still extracts (cell 1 composition).
        _spend(p, 100);
        assertEq(token.balanceOf(attacker), 100, "guardian wins race, permission still extracts");
    }

    // ---------- Cell 6: sequential-nonce wedge surface ----------

    function test_nonceWedge_preAddedTarget() public {
        // Guardian signs add(newOwner) at nonce 0.
        bytes memory addSig = _actionSig(
            signer, MultiOwnable.addOwnerAddress.selector, abi.encode(newOwner), 0, guardianPk
        );
        // Old owner pre-adds newOwner (owner authority), wedging the signed action.
        _batchAs(
            oldOwner,
            address(wallet),
            abi.encodeWithSelector(MultiOwnable.addOwnerAddress.selector, newOwner)
        );
        vm.expectRevert();
        signer.addOwnerAddress(newOwner, 0, addSig);
        assertEq(signer.nextNonce(), 0, "wedged: nonce unconsumed");
        // Guardian re-signs the removal at nonce 0: recovery completes. Wedge cost = 1 re-signature.
        _guardianRemove(signer, IDX_OLD, abi.encode(oldOwner), guardianPk);
        assertFalse(wallet.isOwnerAddress(oldOwner), "recovery completed after re-sign");
    }

    function test_nonceWedge_indexStability() public {
        // Guardian signs remove(SPM at index 2) at nonce 0.
        bytes memory rmSig = _actionSig(
            signer,
            MultiOwnable.removeOwnerAtIndex.selector,
            abi.encode(IDX_SPM, abi.encode(address(spm))),
            0,
            guardianPk
        );
        // Old owner removes PM (index 3) first: indices do not shift (delete, not swap).
        _batchAs(
            oldOwner,
            address(wallet),
            abi.encodeWithSelector(MultiOwnable.removeOwnerAtIndex.selector, IDX_PM, abi.encode(address(pm)))
        );
        // The pre-signed SPM removal still lands exactly.
        signer.removeOwnerAtIndex(IDX_SPM, abi.encode(address(spm)), 0, rmSig);
        assertFalse(wallet.isOwnerAddress(address(spm)), "spm removed by pre-signed action");
        assertFalse(wallet.isOwnerAddress(address(pm)), "pm removed by owner");
    }

    // ---------- Cell 7: nested smart-account guardian ----------

    function _makeGuardianWallet(uint256 gPk) internal returns (CoinbaseSmartWallet gWallet, RecoverySigner gSigner) {
        address g1 = vm.addr(gPk);
        CoinbaseSmartWallet wimpl = new CoinbaseSmartWallet();
        address predicted = factory.getRecoverySignerAddress(g1);
        bytes[] memory owners = new bytes[](2);
        owners[0] = abi.encode(g1);
        owners[1] = abi.encode(predicted);
        MiniProxy proxy = new MiniProxy(
            address(wimpl), abi.encodeWithSelector(CoinbaseSmartWallet.initialize.selector, owners)
        );
        gWallet = CoinbaseSmartWallet(payable(address(proxy)));
        bytes memory gsig = _factorySig(address(gWallet), gPk, factory);
        gSigner = RecoverySigner(factory.createRecoverySigner(MultiOwnable(address(gWallet)), g1, gsig));
    }

    function _guardianWalletSig(CoinbaseSmartWallet gWallet, bytes32 digest, uint256 ownerIdx, uint256 key)
        internal
        returns (bytes memory)
    {
        return _wrapper(ownerIdx, _sign(key, gWallet.replaySafeHash(digest)));
    }

    function test_nestedGuardian_rotationBinding() public {
        (CoinbaseSmartWallet gWallet,) = _makeGuardianWallet(g1Pk);
        address g1 = vm.addr(g1Pk);
        address g2 = vm.addr(g2Pk);

        // Target wallet2 guarded by the guardian wallet (contract guardian via ERC-1271).
        (CoinbaseSmartWallet wallet2, RecoverySigner signer2) = _targetGuardedBy(gWallet, 0, g1Pk);

        // g1 (via guardian wallet) signs add(newOwner) at nonce 0: relay succeeds.
        bytes32 d0 = signer2.hashStruct(MultiOwnable.addOwnerAddress.selector, abi.encode(newOwner), 0);
        signer2.addOwnerAddress(newOwner, 0, _guardianWalletSig(gWallet, d0, 0, g1Pk));
        assertTrue(wallet2.isOwnerAddress(newOwner), "nested guardian add landed");

        // Pre-sign remove(oldOwner) at nonce 1 with g1, then rotate guardian wallet owners g1 -> g2.
        bytes32 d1 = signer2.hashStruct(
            MultiOwnable.removeOwnerAtIndex.selector, abi.encode(0, abi.encode(oldOwner)), 1
        );
        bytes memory staleSig = _guardianWalletSig(gWallet, d1, 0, g1Pk);
        CoinbaseSmartWallet.Call[] memory calls = new CoinbaseSmartWallet.Call[](2);
        calls[0] = CoinbaseSmartWallet.Call({
            target: address(gWallet),
            value: 0,
            data: abi.encodeWithSelector(MultiOwnable.addOwnerAddress.selector, g2)
        });
        calls[1] = CoinbaseSmartWallet.Call({
            target: address(gWallet),
            value: 0,
            data: abi.encodeWithSelector(MultiOwnable.removeOwnerAtIndex.selector, 0, abi.encode(g1))
        });
        vm.prank(g1);
        gWallet.executeBatch(calls);

        // Stale g1 signature dies at validation time (owner slot deleted).
        vm.expectRevert();
        signer2.removeOwnerAtIndex(0, abi.encode(oldOwner), 1, staleSig);
        // g2 (new guardian-wallet owner, index 2) signs fresh: succeeds.
        signer2.removeOwnerAtIndex(0, abi.encode(oldOwner), 1, _guardianWalletSig(gWallet, d1, 2, g2Pk));
        assertFalse(wallet2.isOwnerAddress(oldOwner), "rotated guardian completed recovery");
    }

    function _targetGuardedBy(CoinbaseSmartWallet gWallet, uint256 gOwnerIdx, uint256 gKey)
        internal
        returns (CoinbaseSmartWallet wallet2, RecoverySigner signer2)
    {
        CoinbaseSmartWallet wimpl = new CoinbaseSmartWallet();
        address predicted2 = factory.getRecoverySignerAddress(address(gWallet));
        bytes[] memory owners = new bytes[](2);
        owners[0] = abi.encode(oldOwner);
        owners[1] = abi.encode(predicted2);
        MiniProxy proxy2 = new MiniProxy(
            address(wimpl), abi.encodeWithSelector(CoinbaseSmartWallet.initialize.selector, owners)
        );
        wallet2 = CoinbaseSmartWallet(payable(address(proxy2)));
        bytes32 fStruct = keccak256(abi.encode(keccak256("RecoverySignerFactory(address account)"), address(wallet2)));
        bytes32 fDigest = keccak256(
            abi.encodePacked(
                "\x19\x01", _domainSep("Coinbase Smart Wallet Recovery Signer Factory", address(factory)), fStruct
            )
        );
        bytes memory consent = _guardianWalletSig(gWallet, fDigest, gOwnerIdx, gKey);
        signer2 = RecoverySigner(factory.createRecoverySigner(MultiOwnable(address(wallet2)), address(gWallet), consent));
    }

    function test_twoLevelRecovery() public {
        address g1 = vm.addr(g1Pk);
        address g3 = vm.addr(g3Pk);
        // Guardian wallet G: owner g1, its own RecoverySigner guardian = gk.
        CoinbaseSmartWallet wimpl = new CoinbaseSmartWallet();
        address predictedG = factory.getRecoverySignerAddress(vm.addr(gkPk));
        bytes[] memory ownersG = new bytes[](2);
        ownersG[0] = abi.encode(g1);
        ownersG[1] = abi.encode(predictedG);
        MiniProxy proxyG = new MiniProxy(
            address(wimpl), abi.encodeWithSelector(CoinbaseSmartWallet.initialize.selector, ownersG)
        );
        CoinbaseSmartWallet gWallet = CoinbaseSmartWallet(payable(address(proxyG)));
        bytes memory gsigG = _factorySig(address(gWallet), gkPk, factory);
        RecoverySigner gSigner =
            RecoverySigner(factory.createRecoverySigner(MultiOwnable(address(gWallet)), vm.addr(gkPk), gsigG));

        // Target wallet guarded by G.
        (CoinbaseSmartWallet wallet2, RecoverySigner signer2) = _targetGuardedBy(gWallet, 0, g1Pk);

        // Level 1: gk recovers G (g1 -> g3) through G's own signer.
        _guardianAdd(gSigner, g3, gkPk);
        _guardianRemove(gSigner, 0, abi.encode(g1), gkPk);
        assertFalse(gWallet.isOwnerAddress(g1), "G recovered: g1 out");
        assertTrue(gWallet.isOwnerAddress(g3), "G recovered: g3 in");

        // Level 2: g3 (new G owner, index 2) recovers the target through G.
        bytes32 d0 = signer2.hashStruct(MultiOwnable.addOwnerAddress.selector, abi.encode(newOwner), 0);
        signer2.addOwnerAddress(newOwner, 0, _guardianWalletSig(gWallet, d0, 2, g3Pk));
        bytes32 d1 = signer2.hashStruct(
            MultiOwnable.removeOwnerAtIndex.selector, abi.encode(0, abi.encode(oldOwner)), 1
        );
        signer2.removeOwnerAtIndex(0, abi.encode(oldOwner), 1, _guardianWalletSig(gWallet, d1, 2, g3Pk));
        assertTrue(wallet2.isOwnerAddress(newOwner), "two-level recovery completed");
        assertFalse(wallet2.isOwnerAddress(oldOwner), "target old owner removed");
    }

    // ---------- Cell 8: guardian re-recovery window + signer resurrection ----------

    function test_guardianReRecoveryWindow() public {
        _recover();
        // Guardian retains full owner-mutation power after recovery: can install attacker.
        _guardianAdd(signer, attacker, guardianPk);
        assertTrue(wallet.isOwnerAddress(attacker), "guardian re-recovery installs attacker");
        // New owner removes the signer: guardian power ends.
        _batchAs(
            newOwner,
            address(wallet),
            abi.encodeWithSelector(MultiOwnable.removeOwnerAtIndex.selector, IDX_SIGNER, abi.encode(address(signer)))
        );
        uint256 n = signer.nextNonce();
        bytes memory sig = _actionSig(signer, MultiOwnable.addOwnerAddress.selector, abi.encode(oldOwner), n, guardianPk);
        vm.expectRevert();
        signer.addOwnerAddress(oldOwner, n, sig);
        // Re-adding the signer resurrects guardian power with nonce continuity.
        _batchAs(
            newOwner,
            address(wallet),
            abi.encodeWithSelector(MultiOwnable.addOwnerAddress.selector, address(signer))
        );
        signer.addOwnerAddress(oldOwner, n, sig);
        assertTrue(wallet.isOwnerAddress(oldOwner), "signer resurrection: stale-nonce sig executes");
        assertEq(signer.nextNonce(), n + 1, "nonce continued, not reset");
    }

    // ---------- Cell 9: guardian-executed full cutoff (4 actions) ----------

    function test_guardianFullCutoff() public {
        SpendPermissionManager.SpendPermission memory p = _perm(attacker, 100, 3600, 9);
        _approvePerm(p);
        bytes memory config = _lendConfig(attacker, 200, 3600);
        bytes32 pid = _install(config, 9);

        // Guardian performs the complete cutoff: add new, remove old, remove SPM, remove PM.
        _guardianAdd(signer, newOwner, guardianPk);
        _guardianRemove(signer, IDX_OLD, abi.encode(oldOwner), guardianPk);
        _guardianRemove(signer, IDX_SPM, abi.encode(address(spm)), guardianPk);
        _guardianRemove(signer, IDX_PM, abi.encode(address(pm)), guardianPk);

        vm.prank(attacker);
        vm.expectRevert();
        spm.spend(p, 100);
        vm.expectRevert();
        _lendExec(pid, config, 200, 1, attackerPk);
        assertEq(token.balanceOf(attacker), 0, "full cutoff: zero extraction");
        assertEq(signer.nextNonce(), 4, "four guardian actions consumed");
    }
}
