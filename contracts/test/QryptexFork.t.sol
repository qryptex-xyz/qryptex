// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {console2} from "forge-std/Test.sol";
import {QryptexBase} from "./Base.t.sol";
import {QryptexKeys} from "../src/QryptexKeys.sol";
import {QryptexInbox} from "../src/QryptexInbox.sol";

/// Fork tests against Robinhood Chain mainnet (chain 4663). Run:
///   forge test --match-contract Fork --fork-url <robinhood rpc> --evm-version cancun
/// Without a fork every test logs "skipped" and returns.
contract QryptexForkTest is QryptexBase {
    modifier onlyFork() {
        if (block.chainid != 4663) {
            console2.log("skipped: not a Robinhood Chain fork");
            return;
        }
        _;
    }

    function test_fork_fullFlow_andGas() public onlyFork {
        uint256 g = gasleft();
        QryptexKeys k = new QryptexKeys();
        uint256 deployKeys = g - gasleft();
        g = gasleft();
        QryptexInbox ib = new QryptexInbox(k);
        uint256 deployInbox = g - gasleft();

        vm.prank(bob);
        g = gasleft();
        k.registerKey(bobKey);
        uint256 reg = g - gasleft();

        vm.prank(alice);
        g = gasleft();
        uint256 id = ib.send(bob, 1, kemPart, sealedPart);
        uint256 sendGas = g - gasleft();

        vm.prank(bob);
        g = gasleft();
        ib.ack(id);
        uint256 ackGas = g - gasleft();

        assertEq(k.keyBundle(bob, 1), bobKey);
        assertGt(ib.note(id).chainBlock, 1_000_000, "chain block recorded");
        console2.log("fork block", block.number);
        console2.log("deploy QryptexKeys (execution)", deployKeys);
        console2.log("deploy QryptexInbox (execution)", deployInbox);
        console2.log("registerKey (execution)", reg);
        console2.log("send 94-byte sealed part (execution)", sendGas);
        console2.log("ack (execution)", ackGas);
    }

    function test_fork_blockGasLimit_fitsEveryCall() public onlyFork {
        console2.log("block gas limit", block.gaslimit);
        assertGt(block.gaslimit, 5_000_000);
    }
}
