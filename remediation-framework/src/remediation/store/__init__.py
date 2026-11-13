"""Storage layer: scopes, errors and the ports the rest of the code talks to. No backend lives here yet."""

# Ports not yet defined (deliberately out of Task 25; each lands with the task that needs it):
#   - Database.ping / tenant() / account() / system(): Postgres connection plumbing, no DynamoDB equivalent port.
#   (Task 38: entitlements' _paying -> BillingRepo.subscription, _plan -> PlanRepo.get; both done.)
