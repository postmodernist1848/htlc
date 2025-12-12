// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/**
 * @notice Hash Time-Locked Contract (HTLC) for cross-chain atomic swaps
 */
contract HTLC {
    enum SwapState {
        EMPTY,
        OPEN,
        CLOSED,
        EXPIRED
    }

    struct Swap {
        address payable sender;
        address payable recipient;
        uint256 amount;
        bytes32 hashLock;      // SHA256 hash of the secret
        uint256 timelock;      // UNIX timestamp after which sender can refund
        bytes32 secret;        // Revealed secret (empty until claimed)
        SwapState state;
    }

    mapping(bytes32 => Swap) public swaps;

    event SwapOpened(
        bytes32 indexed swapId,
        address indexed sender,
        address indexed recipient,
        uint256 amount,
        bytes32 hashLock,
        uint256 timelock
    );

    event SwapClosed(
        bytes32 indexed swapId,
        bytes32 secret
    );

    event SwapRefunded(
        bytes32 indexed swapId
    );

    /**
     * @notice Open a new swap by locking ETH
     * @param _recipient The address that can claim the funds with the secret
     * @param _hashLock The SHA256 hash of the secret
     * @param _timelock UNIX timestamp after which sender can refund
     * @return swapId The unique identifier for this swap
     */
    function open(
        address payable _recipient,
        bytes32 _hashLock,
        uint256 _timelock
    ) external payable returns (bytes32 swapId) {
        require(msg.value > 0, "Amount must be > 0");
        require(_recipient != address(0), "Invalid recipient");
        require(_timelock > block.timestamp, "Timelock must be in future");

        swapId = keccak256(
            abi.encodePacked(
                msg.sender,
                _recipient,
                msg.value,
                _hashLock,
                _timelock
            )
        );

        require(swaps[swapId].state == SwapState.EMPTY, "Swap already exists");

        swaps[swapId] = Swap({
            sender: payable(msg.sender),
            recipient: _recipient,
            amount: msg.value,
            hashLock: _hashLock,
            timelock: _timelock,
            secret: bytes32(0),
            state: SwapState.OPEN
        });

        emit SwapOpened(
            swapId,
            msg.sender,
            _recipient,
            msg.value,
            _hashLock,
            _timelock
        );

        return swapId;
    }

    /**
     * @notice Claim the locked funds by providing the secret
     * @param _swapId The unique identifier of the swap
     * @param _secret The preimage of the hashLock
     */
    function close(bytes32 _swapId, bytes32 _secret) external {
        Swap storage swap = swaps[_swapId];

        require(swap.state == SwapState.OPEN, "Swap not open");
        require(swap.recipient == msg.sender, "Not the recipient");
        require(
            sha256(abi.encodePacked(_secret)) == swap.hashLock,
            "Invalid secret"
        );

        swap.secret = _secret;
        swap.state = SwapState.CLOSED;

        emit SwapClosed(_swapId, _secret);

        (bool success, ) = swap.recipient.call{value: swap.amount}("");
        require(success, "Transfer failed");
    }

    /**
     * @notice Refund the locked funds after timelock expires
     * @param _swapId The unique identifier of the swap
     */
    function refund(bytes32 _swapId) external {
        Swap storage swap = swaps[_swapId];

        require(swap.state == SwapState.OPEN, "Swap not open");
        require(swap.sender == msg.sender, "Not the sender");
        require(block.timestamp >= swap.timelock, "Timelock not expired");

        swap.state = SwapState.EXPIRED;

        emit SwapRefunded(_swapId);

        (bool success, ) = swap.sender.call{value: swap.amount}("");
        require(success, "Refund failed");
    }

    /**
     * @notice Get swap details
     * @param _swapId The unique identifier of the swap
     */
    function getSwap(bytes32 _swapId) external view returns (
        address sender,
        address recipient,
        uint256 amount,
        bytes32 hashLock,
        uint256 timelock,
        bytes32 secret,
        SwapState state
    ) {
        Swap storage swap = swaps[_swapId];
        return (
            swap.sender,
            swap.recipient,
            swap.amount,
            swap.hashLock,
            swap.timelock,
            swap.secret,
            swap.state
        );
    }

    /**
     * @notice Check if a secret matches a hash lock
     * @param _secret The secret to check
     * @param _hashLock The hash to verify against
     */
    function checkSecret(bytes32 _secret, bytes32 _hashLock) external pure returns (bool) {
        return sha256(abi.encodePacked(_secret)) == _hashLock;
    }
}
