Feature: Transactions

  @transactions_ci
  Scenario: Funding wallets funds are managed
    Given the genesis block has the following wallet resources:
      | account_index | token_count | token_amount |
      | 1             | 0           | 0            |
      | 2             | 0           | 0            |
    And we have a sponsored genesis fee account with 30 tokens of 50000 value each
    And I have a cluster with capacity of 2 nodes
    And all peers must be mode online after startup in 30 seconds
    And I start nodes with wallet resources:
      | node_name | account_index | wallet_name | connected_to |
      | NODE_1    | 1             | WALLET_1A   |              |
      | NODE_2    | 2             | WALLET_2A   | NODE_1       |
    When I log wallet balances for all wallets
    # Funding wallets have allocated funds at scenario start, so we can send transactions to user wallets
    When wallet "NODE_1_WALLET_FUNDING" has 10000 or more LOGOS in 10 seconds
    When wallet "NODE_2_WALLET_FUNDING" has 10000 or more LOGOS in 10 seconds
    And I send 1 transactions of 1000 LOGOS each from wallet "NODE_1_WALLET_FUNDING" to wallet "WALLET_1A"
    And I send 1 transactions of 1000 LOGOS each from wallet "NODE_2_WALLET_FUNDING" to wallet "WALLET_2A"
    # Now we can split the funds in the user wallets
    When wallet "WALLET_1A" has 1000 or more LOGOS in 120 seconds
    And wallet "WALLET_2A" has 1000 or more LOGOS in 120 seconds
    And I perform 1 coin split transactions for each user wallet with 6 outputs of 100 LOGOS each
    When wallet "WALLET_1A" has 7 or more outputs in 120 seconds
    And wallet "WALLET_2A" has 7 or more outputs in 120 seconds
    # Now we can send multiple outputs back to the funding wallets
    When I send 5 transactions of 100 LOGOS each from wallet "WALLET_1A" to wallet "NODE_1_WALLET_FUNDING"
    And I send 5 transactions of 100 LOGOS each from wallet "WALLET_2A" to wallet "NODE_2_WALLET_FUNDING"
    Then wallet "NODE_1_WALLET_FUNDING" has 6 or more outputs in 120 seconds
    And wallet "NODE_2_WALLET_FUNDING" has 6 or more outputs in 120 seconds
    Then I stop all nodes

  @transactions_ci
  Scenario: Node wallets funds can be drained to user wallets and vice versa
    Given the genesis block has the following wallet resources:
      | account_index | token_count | token_amount |
      | 1             | 0           | 0            |
      | 2             | 0           | 0            |
    And I have a cluster with capacity of 2 nodes
    And all peers must be mode online after startup in 30 seconds
    And I start nodes with wallet resources:
      | node_name | account_index | wallet_name | connected_to |
      | NODE_1    | 1             | WALLET_1A   |              |
      | NODE_2    | 2             | WALLET_2A   | NODE_1       |
    When I log wallet balances for all wallets
    # Funding wallets have allocated funds at scenario start, so we can send transactions to user wallets
    When I drain all node "NODE_1" wallets into "WALLET_1A"
    When wallet "WALLET_1A" has 20000 or more spendable LOGOS in 300 seconds
    When all nodes converged to within 0 blocks in 360 seconds
    When I do a coin split for "WALLET_1A" of 6 UTXOs valued at 1 LOGOS tokens each
    When wallet "WALLET_1A" has 6 or more spendable outputs in 240 seconds
    When all nodes converged to within 0 blocks in 360 seconds
    When I do a coin split for "WALLET_1A" of 6 UTXOs valued at 1 LOGOS tokens each
    When wallet "WALLET_1A" has 12 or more spendable outputs in 240 seconds
    When all nodes converged to within 0 blocks in 360 seconds
    When I log wallet balances for all wallets
    # Now we can drain all user wallets to node wallets again
    When I drain wallet "WALLET_1A" into "NODE_1_WALLET_FUNDING"
    When wallet "NODE_1_WALLET_FUNDING" has 20000 or more LOGOS in 240 seconds
    When I log wallet balances for all wallets
    When I drain wallet "WALLET_1A" into "NODE_1_WALLET_FUNDING"
    When I log wallet balances for all wallets
    Then I stop all nodes

  @transactions_ci
  Scenario: Large inscriptions are included
    Given the genesis block has the following wallet resources:
      | account_index | token_count | token_amount |
      | 1             | 1           | 2000000      |
    And I have a cluster with capacity of 2 nodes
    And I start nodes with wallet resources:
      | node_name | account_index | wallet_name | connected_to |
      | NODE_1    | 1             | WALLET_1A   |              |
    And I start peer node "NODE_2" connected to node "NODE_1"
    When all nodes have at least 2 blocks and converged to within 1 blocks in 180 seconds
    And I submit inscription transaction "INSCRIPTION_32K" of 32 KiB from wallet "WALLET_1A"
    Then transaction "INSCRIPTION_32K" is included on node "NODE_1" in 90 seconds
    And wallet "WALLET_1A" has 1 or more spendable outputs in 240 seconds
    When I submit inscription transaction "INSCRIPTION_128K" of 128 KiB from wallet "WALLET_1A"
    Then transaction "INSCRIPTION_128K" is included on node "NODE_1" in 90 seconds
    And wallet "WALLET_1A" has 1 or more spendable outputs in 240 seconds
    When I submit inscription transaction "INSCRIPTION_512K" of 512 KiB from wallet "WALLET_1A"
    Then transaction "INSCRIPTION_512K" is included on node "NODE_1" in 90 seconds
    And wallet "WALLET_1A" has 1 or more spendable outputs in 240 seconds
    When I submit inscription transaction "INSCRIPTION_896K" of 896 KiB from wallet "WALLET_1A"
    Then transaction "INSCRIPTION_896K" is included on node "NODE_1" in 120 seconds
    Then I stop all nodes

  @transactions_ci
  Scenario: Two nodes two wallets multiple transactions
    Given the genesis block has the following wallet resources:
      | account_index | token_count | token_amount |
      | 1             | 2           | 1000         |
      | 2             | 0           | 0            |
    And we have a sponsored genesis fee account with 2 tokens of 20000 value each
    And I have a cluster with capacity of 2 nodes
    And we use IBD peers
    And all peers must be mode online after startup in 30 seconds
    And I start nodes with wallet resources:
      | node_name | account_index | wallet_name | connected_to |
      | NODE_1    | 1             | WALLET_1A   |              |
      | NODE_2    | 2             | WALLET_2A   | NODE_1       |
    When node "NODE_1" is at height 2 in 240 seconds
    And I send 2 transactions of 500 LOGOS each from wallet "WALLET_1A" to wallet "WALLET_2A"
    When wallet "WALLET_2A" has 2 or more outputs in 120 seconds
    And I send 2 transactions of 250 LOGOS each from wallet "WALLET_2A" to wallet "WALLET_1A"
    When wallet "WALLET_2A" has all submitted transactions settled in 120 seconds
    And tracked wallet fees equal sponsored fee account spent fees
    And wallet "WALLET_1A" has exactly 1500 LOGOS in 120 seconds
    Then I stop all nodes

  @local_transactions_ci
  Scenario: Two nodes two wallets verify fees multiple transactions
    Given the genesis block has the following wallet resources:
      | account_index | token_count | token_amount |
      | 1             | 1           | 10000        |
      | 2             | 0           | 0            |
    And I have a cluster with capacity of 2 nodes
    And we use IBD peers
    And I start nodes with wallet resources:
      | node_name | account_index | wallet_name | connected_to |
      | NODE_1    | 1             | WALLET_1A   |              |
      | NODE_2    | 2             | WALLET_2A   | NODE_1       |
    When I send 1 transactions of 1 LOGOS each from wallet "WALLET_1A" to wallet "WALLET_2A"
    When wallet "WALLET_2A" has 1 or more outputs in 120 seconds
    When I log wallet balances for all wallets
    When I send 1 transactions of 10 LOGOS each from wallet "WALLET_1A" to wallet "WALLET_2A"
    When wallet "WALLET_2A" has 2 or more outputs in 120 seconds
    When I log wallet balances for all wallets
    When I send 1 transactions of 100 LOGOS each from wallet "WALLET_1A" to wallet "WALLET_2A"
    When wallet "WALLET_2A" has 3 or more outputs in 120 seconds
    When I log wallet balances for all wallets
    Then I stop all nodes

  @transactions_ci
  Scenario: Two nodes two wallets multiple outputs one transaction
    Given the genesis block has the following wallet resources:
      | account_index | token_count | token_amount |
      | 1             | 2           | 1000         |
      | 2             | 0           | 0            |
    And we have a sponsored genesis fee account with 2 tokens of 20000 value each
    And I have a cluster with capacity of 2 nodes
    And we use IBD peers
    And all peers must be mode online after startup in 30 seconds
    And I start nodes with wallet resources:
      | node_name | account_index | wallet_name | connected_to |
      | NODE_1    | 1             | WALLET_1A   |              |
      | NODE_2    | 2             | WALLET_2A   | NODE_1       |
    When node "NODE_1" is at height 2 in 240 seconds
    And I send one transaction with 2 outputs of 500 LOGOS each from wallet "WALLET_1A" to wallet "WALLET_2A"
    When wallet "WALLET_2A" has 2 or more outputs in 120 seconds
    And I send 2 transactions of 250 LOGOS each from wallet "WALLET_2A" to wallet "WALLET_1A"
    When wallet "WALLET_2A" has all submitted transactions settled in 120 seconds
    And wallet "WALLET_1A" has exactly 1500 LOGOS in 120 seconds
    Then I stop all nodes

  @transactions_ci
  Scenario: Many nodes with wallets startup
    Given the genesis block has the following wallet resources:
      | account_index | token_count | token_amount |
      | 1             | 2           | 10000        |
      | 2             | 0           | 0            |
      | 3             | 0           | 0            |
      | 4             | 0           | 0            |
      | 5             | 0           | 0            |
      | 6             | 0           | 0            |
      | 7             | 0           | 0            |
      | 8             | 0           | 0            |
      | 9             | 0           | 0            |
      | 10            | 0           | 0            |
    And I have a cluster with capacity of 10 nodes
    And I start nodes with wallet resources:
      | node_name | account_index | wallet_name | connected_to |
      | NODE_2    | 2             | WALLET_2A   | NODE_1       |
      | NODE_3    | 3             | WALLET_3A   | NODE_1       |
      | NODE_4    | 4             | WALLET_4A   | NODE_1       |
      | NODE_5    | 5             | WALLET_5A   | NODE_10      |
      | NODE_6    | 6             | WALLET_6A   | NODE_10      |
      | NODE_1    | 1             | WALLET_1A   |              |
      | NODE_7    | 7             | WALLET_7A   | NODE_4       |
      | NODE_8    | 8             | WALLET_8A   | NODE_1       |
      | NODE_9    | 9             | WALLET_9A   | NODE_5       |
      | NODE_10   | 10            | WALLET_10A  | NODE_1       |
    When node "NODE_1" is at height 2 in 240 seconds
    And I send 2 transactions of 500 LOGOS each from wallet "WALLET_1A" to wallet "WALLET_10A"
    When wallet "WALLET_1A" has 0 or less encumbered outputs in 120 seconds
    When wallet "WALLET_10A" has 2 or more outputs in 60 seconds
    Then I stop all nodes

  @transactions_ci
  Scenario: Coin split with multiple transactions
    Given the genesis block has the following wallet resources:
      | account_index | token_count | token_amount |
      | 1             | 3           | 100000       |
      | 2             | 0           | 0            |
    And I have a cluster with capacity of 2 nodes
    And we use IBD peers
    And all peers must be mode online after startup in 30 seconds
    And I start nodes with wallet resources:
      | node_name | account_index | wallet_name | connected_to |
      | NODE_1    | 1             | WALLET_1A   |              |
      | NODE_2    | 2             | WALLET_2A   | NODE_1       |
    When node "NODE_1" is at height 2 in 300 seconds
    And I do a coin split for "WALLET_1A" of 10 UTXOs valued at 5000 LOGOS tokens each
    When wallet "WALLET_1A" has 12 or more spendable outputs in 240 seconds
    And I send 5 transactions of 2000 LOGOS each from wallet "WALLET_1A" to wallet "WALLET_2A"
    And I send one transaction with 2 outputs of 2000 LOGOS each from wallet "WALLET_1A" to wallet "WALLET_2A"
    When wallet "WALLET_2A" has 7 or more outputs and 14000 or more LOGOS in 120 seconds
    Then I stop all nodes

  @transactions_ci
  Scenario: Continuous coin split transactions round robin
    Given the genesis block has the following wallet resources:
      | account_index | token_count | token_amount |
      | 1             | 1           | 100000       |
      | 2             | 1           | 100000       |
    And I have a cluster with capacity of 2 nodes
    # Split outputs and change need four more blocks before they can be spent.
    # Allow more frequent blocks and release queued Blend messages every round.
    And I have deployment config override "eras.0.cryptarchia.slot_activation_coeff.numerator" as "1"
    And I have deployment config override "eras.0.cryptarchia.slot_activation_coeff.denominator" as "8"
    And I have deployment config override "eras.0.blend.core.scheduler.delayer.maximum_release_delay_in_rounds" as "1"
    And I start nodes with wallet resources:
      | node_name | account_index | wallet_name | connected_to |
      | NODE_1    | 1             | WALLET_1A   |              |
      | NODE_2    | 2             | WALLET_2A   | NODE_1       |
    When node "NODE_1" is at height 2 in 300 seconds
    When I perform continuous transactions on user wallets with 5 coin split outputs of 4000 LOGOS, 5 transactions of 900 LOGOS each for 3 cycles and timeout of 600 seconds with 0 epochs headroom
    Then I stop all nodes

  @transactions_ci
  Scenario: Continuous transactions next wallet with coin split
    Given the genesis block has the following wallet resources:
      | account_index | token_count | token_amount |
      | 1             | 3           | 200000       |
      | 2             | 3           | 200000       |
    And I have a cluster with capacity of 2 nodes
    And I start nodes with wallet resources:
      | node_name | account_index | wallet_name | connected_to |
      | NODE_1    | 1             | WALLET_1A   |              |
      | NODE_2    | 2             | WALLET_2A   | NODE_1       |
    When all nodes have at least 2 blocks and converged to within 1 blocks in 300 seconds
    And I perform 3 coin split transactions for each user wallet with 6 outputs of 20000 LOGOS each
    And I verify each wallet has minimum 18 outputs "available" in 300 seconds
    And I perform 3 stress continuous cycles with 12 transactions of 1000 LOGOS to the next user wallet with 0 epochs headroom
    Then I stop all nodes

  @transactions_ci
  Scenario: Coin split with many transfers to other
    Given the genesis block has the following wallet resources:
      | account_index | token_count | token_amount |
      | 1             | 4           | 45000        |
      | 2             | 0           | 0            |
    And I have a cluster with capacity of 2 nodes
    And I start nodes with wallet resources:
      | node_name | account_index | wallet_name | connected_to |
      | NODE_1    | 1             | WALLET_1A   |              |
      | NODE_2    | 2             | WALLET_2A   | NODE_1       |
    When node "NODE_1" is at height 2 in 300 seconds
    # Coin split
    And I do a coin split for "WALLET_1A" of 6 UTXOs valued at 6000 LOGOS tokens each
    And I do a coin split for "WALLET_1A" of 6 UTXOs valued at 6000 LOGOS tokens each
    And I do a coin split for "WALLET_1A" of 6 UTXOs valued at 6000 LOGOS tokens each
    And I do a coin split for "WALLET_1A" of 6 UTXOs valued at 6000 LOGOS tokens each
    # Many small transfers to other wallet
    When wallet "WALLET_1A" has 24 or more spendable outputs in 240 seconds
    And I send 12 transactions of 1000 LOGOS each from wallet "WALLET_1A" to wallet "WALLET_2A"
    When wallet "WALLET_2A" has 12 or more outputs in 240 seconds
    # All outputs accounted for: 4 x 45000 less the 12 x 1000 sent, less the fees
    When wallet "WALLET_1A" has 168000 or less LOGOS in 180 seconds
    When wallet "WALLET_1A" has 0 or less encumbered outputs in 60 seconds
    Then I stop all nodes

  @transactions_ci
  Scenario: Two fork chains join later and preserve persisted state wallet balances
    Given the genesis block has the following wallet resources:
      | account_index | token_count | token_amount |
      | 1             | 2           | 6000         |
      | 2             | 2           | 6000         |
      | 4             | 2           | 6000         |
      | 5             | 2           | 6000         |
      | 7             | 0           | 0            |
      | 8             | 0           | 0            |
    And I have a cluster with capacity of 5 nodes
    And no nodes are declared as blend providers
    And we use IBD peers
    And all peers must be mode online after startup in 30 seconds
    And we will have distinct node groups to query wallet balances:
      | group_name | node_name       |
      | FORK_A     | NODE_1          |
      | FORK_A     | NODE_2          |
      | FORK_B     | NODE_4          |
      | FORK_B     | NODE_5          |
      | FORK_BURN  | NODE_BURN       |
      | FORK_BURN  | NODE_BURN_BUDDY |
    And I start nodes with wallet resources:
      | node_name       | account_index | wallet_name       | connected_to |
      | NODE_1          | 1             | WALLET_1A         |              |
      | NODE_2          | 2             | WALLET_2A         | NODE_1       |
      | NODE_4          | 4             | WALLET_4A         |              |
      | NODE_5          | 5             | WALLET_5A         | NODE_4       |
      | NODE_BURN       | 7             | WALLET_BURN       |              |
      | NODE_BURN_BUDDY | 8             | WALLET_BURN_BUDDY | NODE_BURN    |
    When node "NODE_1" is at height 2 in 240 seconds
    And node "NODE_4" is at height 2 in 180 seconds
    # Fork A transfer: each wallet sends half its funds
    And I send 1 transactions of 700 LOGOS each from wallet "WALLET_1A" to wallet "WALLET_BURN"
    And I send 1 transactions of 700 LOGOS each from wallet "WALLET_1A" to wallet "WALLET_2A"
    And I send 1 transactions of 700 LOGOS each from wallet "WALLET_2A" to wallet "WALLET_BURN"
    And I send 1 transactions of 700 LOGOS each from wallet "WALLET_2A" to wallet "WALLET_1A"
    # Fork B transfer: each wallet sends half its funds
    And I send 1 transactions of 700 LOGOS each from wallet "WALLET_4A" to wallet "WALLET_BURN"
    And I send 1 transactions of 700 LOGOS each from wallet "WALLET_4A" to wallet "WALLET_5A"
    And I send 1 transactions of 700 LOGOS each from wallet "WALLET_5A" to wallet "WALLET_BURN"
    And I send 1 transactions of 700 LOGOS each from wallet "WALLET_5A" to wallet "WALLET_4A"
    When wallet "WALLET_1A" has all submitted transactions settled in 240 seconds
    And wallet "WALLET_2A" has all submitted transactions settled in 240 seconds
    And wallet "WALLET_4A" has all submitted transactions settled in 240 seconds
    And wallet "WALLET_5A" has all submitted transactions settled in 240 seconds
    # Each wallet should now have 3 outputs: one received + two change (allow for fees)
    When wallet "WALLET_1A" has 3 or more outputs in 120 seconds
    And wallet "WALLET_2A" has 3 or more outputs in 60 seconds
    And wallet "WALLET_4A" has 3 or more outputs in 60 seconds
    And wallet "WALLET_5A" has 3 or more outputs in 60 seconds
    # Keep one post-transfer block on each fork before bridging them.
    When node "NODE_1" is at height 4 in 180 seconds
    And node "NODE_4" is at height 4 in 180 seconds
    # Bridge the two forks
    When I start peer node "NODE_JOIN" connected to node "NODE_1" and node "NODE_4"
    # Wait for all nodes to converge on the same chain and for the transactions to be mined in the new combined chain
    When node "NODE_JOIN" is at height 8 in 180 seconds
    # Both fork transaction sets must be recovered after the chains join.
    When wallet "WALLET_1A" has 3 or more outputs in 120 seconds
    And wallet "WALLET_2A" has 3 or more outputs in 10 seconds
    And wallet "WALLET_4A" has 3 or more outputs in 10 seconds
    And wallet "WALLET_5A" has 3 or more outputs in 10 seconds
    # 2 x 6000 less the 700 burnt, less the fees: the 700 each wallet sends its
    # partner comes back from the partner
    When wallet "WALLET_1A" has 11300 or less LOGOS in 10 seconds
    And wallet "WALLET_2A" has 11300 or less LOGOS in 10 seconds
    And wallet "WALLET_4A" has 11300 or less LOGOS in 10 seconds
    And wallet "WALLET_5A" has 11300 or less LOGOS in 10 seconds
    Then I stop all nodes

  @transactions_ci
  Scenario: Largest coin split followed by largest coin join transaction succeed
    Given the genesis block has the following wallet resources:
      | account_index | token_count | token_amount |
      | 1             | 1           | 6000         |
      | 2             | 0           | 0            |
    And we have a sponsored genesis fee account with 4 tokens of 20000 value each
    And I have a cluster with capacity of 2 nodes
    And I start nodes with wallet resources:
      | node_name | account_index | wallet_name | connected_to |
      | NODE_1    | 1             | WALLET_1A   |              |
      | NODE_2    | 2             | WALLET_2A   | NODE_1       |
    When node "NODE_1" is at height 2 in 240 seconds
    # A ZkTransfer creates at most 8 notes: 6 split notes, the sender change and
    # the fee sponsor change
    And I do a coin split for "WALLET_1A" of 6 UTXOs valued at 1000 LOGOS tokens each
    # Do a transfer to the other wallet
    When wallet "WALLET_1A" has 6 or more outputs in 180 seconds
    And I send 1 transactions of 1000 LOGOS each from wallet "WALLET_1A" to wallet "WALLET_2A"
    When wallet "WALLET_2A" has 1 or more outputs in 180 seconds
    When wallet "WALLET_1A" has 1 or more outputs and 1000 or more LOGOS in 10 seconds
    # A ZkTransfer spends at most 4 notes: 3 notes of the wallet joined into
    # one and the fee sponsor note
    And I send 1 transactions of 3000 LOGOS each from wallet "WALLET_1A" to wallet "WALLET_1A"
    When wallet "WALLET_1A" has 0 or less encumbered outputs in 60 seconds
    When wallet "WALLET_1A" has exactly 3 outputs and 5000 LOGOS in 20 seconds
    And tracked wallet fees equal sponsored fee account spent fees
    Then I stop all nodes

  @transactions_ci
  Scenario: Transaction with multiple inputs and multiple outputs
    Given the genesis block has the following wallet resources:
      | account_index | token_count | token_amount |
      | 1             | 3           | 2500         |
      | 2             | 0           | 0            |
    And we have a sponsored genesis fee account with 2 tokens of 20000 value each
    And I have a cluster with capacity of 2 nodes
    And I start nodes with wallet resources:
      | node_name | account_index | wallet_name | connected_to |
      | NODE_1    | 1             | WALLET_1A   |              |
      | NODE_2    | 2             | WALLET_2A   | NODE_1       |
    When node "NODE_1" is at height 2 in 240 seconds
    # A ZkTransfer spends at most 4 notes and creates at most 8. The wallet has
    # 3 x 2500 = 7500 LOGOS, so this transaction spends its 3 notes and the fee
    # sponsor note, and creates 6 notes of 1000 LOGOS and the two changes.
    And I send one transaction with 6 outputs of 1000 LOGOS each from wallet "WALLET_1A" to wallet "WALLET_2A"
    When wallet "WALLET_2A" has 6 or more outputs in 60 seconds
    And wallet "WALLET_1A" has exactly 1500 LOGOS in 20 seconds
    And tracked wallet fees equal sponsored fee account spent fees
    Then I stop all nodes

  @transactions_ci
  Scenario: Preverification rejects a structurally invalid transaction
    Given the genesis block has the following wallet resources:
      | account_index | token_count | token_amount |
      | 1             | 2           | 1000         |
    And I have a cluster with capacity of 1 nodes
    And I start nodes with wallet resources:
      | node_name | account_index | wallet_name | connected_to |
      | NODE_1    | 1             | WALLET_1A   |              |
    When node "NODE_1" is at height 2 in 240 seconds
    And I submit a stateless-invalid transfer transaction "BAD_TX" to node "NODE_1"
    Then transaction "BAD_TX" is rejected during preverification
    Then I stop all nodes

  @transactions_ci
  Scenario: Invalid transactions do not block valid transactions
    Given the genesis block has the following wallet resources:
      | account_index | token_count | token_amount |
      | 1             | 2           | 6000         |
      | 2             | 0           | 0            |
    And I have a cluster with capacity of 2 nodes
    And I start nodes with wallet resources:
      | node_name | account_index | wallet_name | connected_to |
      | NODE_1    | 1             | WALLET_1A   |              |
      | NODE_2    | 2             | WALLET_2A   | NODE_1       |
    When node "NODE_1" is at height 2 in 240 seconds
    And I submit invalid transfer transaction "BAD_TX" to node "NODE_1"
    And I submit funded transfer transaction "GOOD_TX" of 1 LOGOS from wallet "WALLET_1A" to wallet "WALLET_2A"
    Then transaction "GOOD_TX" is included on node "NODE_1" in 120 seconds
    And transaction "BAD_TX" is not included in 30 seconds
    Then I stop all nodes

  @transactions_ci
  Scenario: Continuous wallet funding survives natural forks without reusing in-flight notes
    Given the genesis block has the following wallet resources:
      | account_index | token_count | token_amount |
      | 1             | 2           | 4500000       |
      | 2             | 2           | 4500000       |
      | 3             | 2           | 4500000       |
    And I have a cluster with capacity of 3 nodes
    And no nodes are declared as blend providers
    And we use IBD peers
    And I have deployment config override "eras.0.time.slot_duration_in_seconds" as "1"
    And I have deployment config override "eras.0.cryptarchia.slot_activation_coeff.numerator" as "1"
    And I have deployment config override "eras.0.cryptarchia.slot_activation_coeff.denominator" as "2"
    And I start nodes with wallet resources:
      | node_name | account_index | wallet_name | connected_to |
      | NODE_1    | 1             | WALLET_1A   |              |
      | NODE_2    | 2             | WALLET_2A   | NODE_1       |
      | NODE_3    | 3             | WALLET_3A   | NODE_1       |
    When node "NODE_1" is at height 2 in 240 seconds
    And wallet "WALLET_1A" sends 10 notes of 400000 LOGOS to node "NODE_1" funding wallet as "FUNDING_TOPUP"
    And transaction "FUNDING_TOPUP" is included on node "NODE_1" in 240 seconds
    And I fund 200 transactions paying 100 LOGOS from node "NODE_1" wallet to wallet "WALLET_2A" retrying every 1 seconds for 600 seconds each as prefix "SOAK"
    Then all transactions with prefix "SOAK" are finalized on node "NODE_1" in 900 seconds
    And I stop all nodes

  # TODO: enable this test if/when this is fixed in wallet
  @undefined_behaviour
  Scenario: Wallet double-hands a note after restart
    Given the genesis block has the following wallet resources:
      | account_index | token_count | token_amount |
      | 1             | 2           | 25000        |
      | 4             | 2           | 25000        |
    And I have a cluster with capacity of 2 nodes
    And no nodes are declared as blend providers
    And we use IBD peers
    And I have deployment config override "eras.0.time.slot_duration_in_seconds" as "1"
    And I have deployment config override "eras.0.cryptarchia.slot_activation_coeff.numerator" as "1"
    And I have deployment config override "eras.0.cryptarchia.slot_activation_coeff.denominator" as "2"
    And I start nodes with wallet resources:
      | node_name | account_index | wallet_name | connected_to |
      | NODE_1    | 1             | WALLET_1A   | NODE_4       |
      | NODE_4    | 4             | WALLET_4A   |              |
    When node "NODE_1" is at height 2 in 240 seconds
    And wallet "WALLET_1A" sends 1 notes of 9000 LOGOS to node "NODE_1" funding wallet as "TOPUP_A"
    And wallet "WALLET_1A" sends 1 notes of 8000 LOGOS to node "NODE_1" funding wallet as "TOPUP_B"
    And transaction "TOPUP_A" is included on node "NODE_1" in 240 seconds
    And transaction "TOPUP_B" is included on node "NODE_1" in 240 seconds
    When I stop node "NODE_4"
    And I fund a transaction paying 100 LOGOS from node "NODE_1" wallet to wallet "WALLET_4A" as "DH_1"
    And transaction "DH_1" is included on node "NODE_1" in 240 seconds
    And node "NODE_1" alone reaches height 8 in 240 seconds
    When I stop node "NODE_1"
    And I restart node "NODE_4"
    And node "NODE_4" alone reaches height 14 in 300 seconds
    When I restart node "NODE_1"
    And node "NODE_1" is at height 14 in 240 seconds
    And I fund a transaction paying 150 LOGOS from node "NODE_1" wallet to wallet "WALLET_4A" as "DH_2"
    Then all transactions with prefix "DH" are finalized on node "NODE_1" in 300 seconds
    And I stop all nodes
