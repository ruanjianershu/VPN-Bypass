import Foundation

private enum HarnessResource: Hashable {
    case route(String)
    case resolver(String)
}

private struct HarnessJournal {
    let owned: Set<HarnessResource>
    let borrowed: Set<HarnessResource>
}

private struct HarnessCleanupPlan {
    let routesToDelete: [HarnessResource]
    let resolversToDelete: [HarnessResource]
}

private enum HarnessCleanupPlanner {
    static func makePlan(
        journal: HarnessJournal,
        observed: Set<HarnessResource>
    ) -> HarnessCleanupPlan {
        let deletable = journal.owned
            .subtracting(journal.borrowed)
            .intersection(observed)
        return HarnessCleanupPlan(
            routesToDelete: deletable.filter {
                if case .route = $0 { return true }
                return false
            },
            resolversToDelete: deletable.filter {
                if case .resolver = $0 { return true }
                return false
            }
        )
    }
}

@main
struct OpenConnectProcessServiceHarness {
    static func main() {
        let journal = HarnessJournal(
            owned: [
                .route("22.50.0.0/16"),
                .resolver("vpn-bypass-owned.test")
            ],
            borrowed: [
                .route("172.16.40.0/21"),
                .resolver("vpn-bypass-borrowed.test")
            ]
        )
        let observed: Set<HarnessResource> = [
            .route("22.50.0.0/16"),
            .route("172.16.40.0/21"),
            .resolver("vpn-bypass-owned.test"),
            .resolver("vpn-bypass-borrowed.test")
        ]

        let plan = HarnessCleanupPlanner.makePlan(
            journal: journal,
            observed: observed
        )

        precondition(plan.routesToDelete == [.route("22.50.0.0/16")])
        precondition(plan.resolversToDelete == [.resolver("vpn-bypass-owned.test")])

        print("openconnect-helper-harness: cleanup ownership policy passed")
    }
}
