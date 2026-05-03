# Configuration

### Trust Boundary Interfaces
 - Two trust boundary interfaces that indicate which linux interface to read from
 - Boundary Risk weights that adds multipliers to ERS based on which trust boundary i.e. TB2 is higher because gateway-to-cloud is more risky

### Timing Parameters
 - Timing parameters for how long to observe before building a baseline (part of learning aspect) and how often to score i.e. learning for 300 seconds and scoring happens every 10 seconds.

### ERS weights
- weights for each of the components in the final score

### Decision Thresholds
- These are the bounadies for the classical, pq and hybrid + thresholds for rekeying (look into)


