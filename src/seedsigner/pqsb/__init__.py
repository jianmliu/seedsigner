"""PQSB (Practical Quantum Safe Bitcoin) on SeedSigner: the device side of SegWit PQSB with the lock's ordinary key
held by this device. Experimental.

The device keeps no state. Every secret of a lock is derived from the seed and (network, level, lock index); the lock
script is rebuilt from them each time, so a host cannot present another script. The host does the search, which
needs the lock's secrets: the device releases them only after the user confirms the spend's outputs and fee, and
signs the lock's last check only for outputs the user confirms again. See script.py and device.py.
"""
