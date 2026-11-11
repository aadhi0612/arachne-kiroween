"""Storage layer: scopes, errors and the ports the rest of the code talks to. No backend lives here yet."""

# Ports not yet defined (deliberately out of Task 25; each lands with the task that needs it):
#   - Database.ping / tenant() / account() / system(): Postgres connection plumbing, no DynamoDB equivalent port.
#   - metering/entitlements.py _paying (subscriptions SQL) -> BillingRepo (Task 33).
#   - metering/entitlements.py _plan (plans SQL) -> PlanRepo (Task 38).
