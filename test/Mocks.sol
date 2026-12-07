// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

import {IERC20} from "openzeppelin-contracts/contracts/token/ERC20/IERC20.sol";
import {Id, Market, MarketParams, Position} from "../src/interfaces/morpho/BlueTypes.sol";
import {IMorphoBlue} from "../src/interfaces/morpho/IMorphoBlue.sol";

/// @dev Minimal ERC1967 proxy for harness use only (test tooling, not target code).
contract MiniProxy {
    bytes32 internal constant SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    constructor(address impl, bytes memory initCalldata) {
        assembly {
            sstore(SLOT, impl)
        }
        if (initCalldata.length > 0) {
            (bool ok, bytes memory r) = impl.delegatecall(initCalldata);
            if (!ok) {
                assembly {
                    revert(add(r, 32), mload(r))
                }
            }
        }
    }

    fallback() external payable {
        assembly {
            let impl := sload(SLOT)
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), impl, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            if iszero(ok) { revert(0, returndatasize()) }
            return(0, returndatasize())
        }
    }

    receive() external payable {}
}

contract MockERC20 is IERC20 {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    uint256 public totalSupply;
    /// @dev fee in bps taken on transferFrom (delivered = amount - fee)
    uint256 public feeBps;
    /// @dev if true, approve returns false without reverting
    bool public approveReturnsFalse;

    function setFeeBps(uint256 f) external {
        feeBps = f;
    }

    function setApproveReturnsFalse(bool b) external {
        approveReturnsFalse = b;
    }

    function mint(address to, uint256 amt) external {
        balanceOf[to] += amt;
        totalSupply += amt;
    }

    function approve(address spender, uint256 amt) external returns (bool) {
        if (approveReturnsFalse) return false;
        allowance[msg.sender][spender] = amt;
        return true;
    }

    function transfer(address to, uint256 amt) external returns (bool) {
        balanceOf[msg.sender] -= amt;
        balanceOf[to] += amt;
        return true;
    }

    function transferFrom(address from, address to, uint256 amt) external returns (bool) {
        uint256 a = allowance[from][msg.sender];
        require(a >= amt, "allowance");
        allowance[from][msg.sender] = a - amt;
        balanceOf[from] -= amt;
        uint256 delivered = amt - (amt * feeBps) / 10000;
        balanceOf[to] += delivered;
        return true;
    }
}

contract MockVault {
    MockERC20 public assetToken;
    mapping(address => uint256) public sharesOf;
    bool public paused;
    uint256 public totalDeposited;

    constructor(MockERC20 asset_) {
        assetToken = asset_;
    }

    function asset() external view returns (address) {
        return address(assetToken);
    }

    function setPaused(bool p) external {
        paused = p;
    }

    function deposit(uint256 assets, address receiver) external returns (uint256) {
        require(!paused, "paused");
        require(assetToken.transferFrom(msg.sender, address(this), assets), "pull");
        sharesOf[receiver] += assets;
        totalDeposited += assets;
        return assets;
    }
}

contract MockOracle {
    uint256 public priceValue;

    function setPrice(uint256 p) external {
        priceValue = p;
    }

    function price() external view returns (uint256) {
        return priceValue;
    }
}

interface IMockIrm {
    function borrowRate(MarketParams memory mp, Market memory m) external returns (uint256);
}

contract MockMorpho is IMorphoBlue {
    mapping(bytes32 => MarketParams) internal _params;
    mapping(bytes32 => Market) internal _markets;
    mapping(bytes32 => mapping(address => Position)) internal _positions;
    /// @dev interest added to totalBorrowAssets on each accrueInterest (simulates accrual)
    uint256 public accrueDelta;
    bool public irmReenterAttempted;
    bool public irmReenterSucceeded;
    address public reenterTarget;
    bytes public reenterCalldata;

    function setAccrueDelta(uint256 d) external {
        accrueDelta = d;
    }

    function setReenter(address target, bytes memory data) external {
        reenterTarget = target;
        reenterCalldata = data;
    }

    function createMarket(MarketParams memory mp) external {
        Id id = _id(mp);
        _params[Id.unwrap(id)] = mp;
        Market storage m = _markets[Id.unwrap(id)];
        m.lastUpdate = uint128(block.timestamp);
    }

    function _id(MarketParams memory mp) internal pure returns (Id) {
        return Id.wrap(keccak256(abi.encode(mp)));
    }

    function idOf(MarketParams memory mp) external pure returns (Id) {
        return _id(mp);
    }

    function setPosition(Id id, address user, uint128 borrowShares, uint128 collateral) external {
        Position storage p = _positions[Id.unwrap(id)][user];
        p.borrowShares = borrowShares;
        p.collateral = collateral;
    }

    function setMarketTotals(Id id, uint128 totalBorrowAssets, uint128 totalBorrowShares) external {
        Market storage m = _markets[Id.unwrap(id)];
        m.totalBorrowAssets = totalBorrowAssets;
        m.totalBorrowShares = totalBorrowShares;
    }

    function idToMarketParams(Id id) external view returns (MarketParams memory) {
        return _params[Id.unwrap(id)];
    }

    function market(Id id) external view returns (Market memory) {
        return _markets[Id.unwrap(id)];
    }

    function position(Id id, address user) external view returns (Position memory) {
        return _positions[Id.unwrap(id)][user];
    }

    function accrueInterest(MarketParams memory mp) external {
        Id id = _id(mp);
        Market storage m = _markets[Id.unwrap(id)];
        // IRM hook: reentrancy probe
        if (reenterTarget != address(0)) {
            irmReenterAttempted = true;
            (bool ok,) = reenterTarget.call(reenterCalldata);
            irmReenterSucceeded = ok;
        }
        if (mp.irm != address(0) && mp.irm.code.length > 0) {
            (bool ok,) = mp.irm.call(abi.encodeWithSelector(IMockIrm.borrowRate.selector, mp, m));
            ok;
        }
        m.totalBorrowAssets += uint128(accrueDelta);
        m.lastUpdate = uint128(block.timestamp);
    }

    function supplyCollateral(MarketParams memory mp, uint256 assets, address onBehalf, bytes memory) external {
        require(MockERC20(mp.collateralToken).transferFrom(msg.sender, address(this), assets), "pull");
        _positions[Id.unwrap(_id(mp))][onBehalf].collateral += uint128(assets);
    }
}

contract MockWETH is MockERC20 {
    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
        totalSupply += msg.value;
    }
}

/// @dev Policy that returns arbitrary account calldata (malicious-policy seam probe).
contract EvilPolicy {
    address public manager;
    bytes public evilCalldata;

    constructor(address manager_) {
        manager = manager_;
    }

    function setEvil(bytes memory d) external {
        evilCalldata = d;
    }

    function onInstall(bytes32, address, bytes calldata) external {}

    function onExecute(bytes32, address, bytes calldata, bytes calldata, address)
        external
        view
        returns (bytes memory, bytes memory)
    {
        return (evilCalldata, "");
    }

    function onPostExecute(bytes32, address, bytes calldata) external {}

    function onUninstall(bytes32, address, bytes calldata, bytes calldata, address) external {}

    function onReplace(bytes32, address, bytes calldata, bytes calldata, address, bytes32, uint8) external {}
}
