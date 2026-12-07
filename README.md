# Coinbase Smart Wallet recovery — delegated authority survives owner rotation (PoC)

Foundry proof-of-concept for a recovery-composition issue across Coinbase
Smart Wallet, RecoverySigner, SpendPermissionManager, and PolicyManager
(Cantina Coinbase bounty, Tier 1).

## The issue in one paragraph

Guardian recovery through `RecoverySigner` rotates the wallet's owner set:
the guardian adds a new owner and removes the old one. Nothing in that flow
touches standing delegated authority that the old owner granted before the
rotation. `SpendPermissionManager` validity is `approved && !revoked` with
no binding to the owner set that granted it, and `PolicyManager` execution
checks only that a policy is installed and inside its validity window. So a
spend permission or policy that a compromised owner key granted to an
attacker address before recovery keeps working after recovery completes,
period after period, until the new owner separately finds and revokes each
one. The standard two-action recovery (add new owner, remove old owner)
does not stop the extraction.

## Numbers from the tests

- Spend permission (allowance 100 per 3600s period, spender = attacker):
  after recovery the attacker spends 100 in period 1 and another 100 in
  period 2 (total 200). Extraction stops only when the new owner revokes.
- Morpho lend policy (deposit limit 200 per 3600s, executor = attacker):
  after recovery the attacker deposits 200 of wallet funds in period 1 and
  200 more in period 2 (400 total shares). Stops only on uninstall.
- Removing SpendPermissionManager as an owner blocks spends, but re-adding
  it resurrects the permission (spend of 100 succeeds again). Manager
  removal is not revocation. Revocation is permanent across removal/re-add.
- Full cutoff by the guardian takes 4 signed actions (add new owner, remove
  old owner, remove SpendPermissionManager, remove PolicyManager); after
  that, extraction is 0. The standard 2-action recovery leaves both
  managers and all their grants live.
- Controls that die correctly at rotation: old-owner `executeBatch`
  reverts `Unauthorized`, old-owner ERC-1271 validation reverts, and an
  unsubmitted `approveWithSignature` signed by the old owner reverts after
  rotation. Only already-approved standing grants survive.

## What this is not

- ERC-20 allowances also survive rotation; that is standard EVM behaviour
  and is recorded in the tests only as a control, not claimed as a bug.
- Cantina's November 2024 Spend Permissions competition finding 3.1.1
  covers `isApproved` returning true after the manager is removed as an
  owner (a dApp DoS framing where spends fail). This PoC covers the
  opposite direction: spends succeed and extract funds after a guardian
  recovery rotates the owner set while the manager stays installed.

## Run

```
forge test --match-contract RecoveryCompositionTest -vv
```

12 tests, all passing. Sources under `src/` are the deployed exact-match
Coinbase contracts (Smart Wallet, RecoverySigner, SpendPermissionManager,
PolicyManager, MorphoLendPolicy) with test mocks under `test/`.

## Test map

- `test_survival_spmSpendAfterRecovery` — spend permission extraction, 2 periods.
- `test_survival_policyAfterRecovery` — policy execution, 2 periods.
- `test_survival_allowance_oldOwnerDeath` — allowance control + old-owner authority death.
- `test_managerRemovalIsNotRevocation` — removal blocks, re-add resurrects, revoke is permanent.
- `test_defangRace_attackerFirst` / `test_defangRace_guardianFirst` — recovery race, both orderings.
- `test_nonceWedge_preAddedTarget` / `test_nonceWedge_indexStability` — sequential-nonce wedge surface.
- `test_nestedGuardian_rotationBinding` — smart-account guardian, stale signature dies at rotation.
- `test_twoLevelRecovery` — guardian wallet recovered through its own signer, then recovers the target.
- `test_guardianReRecoveryWindow` — guardian keeps owner-mutation power until the signer is removed.
- `test_guardianFullCutoff` — 4-action guardian cutoff stops all extraction.
