from datetime import date
from typing import Optional

import strawberry
from strawberry.extensions import MaxTokensLimiter, QueryDepthLimiter

from .billing import credit_order
from .credit_policy import can_issue_credit
from .reports import report_store
from .search import search_store
from .owner_reports import owner_report_search
from .workspace_query import resolve_workspace


DateOnly = strawberry.scalar(
    date,
    name="DateOnly",
    serialize=lambda value: value.isoformat(),
    parse_value=date.fromisoformat,
)


@strawberry.input
class WorkspaceInput:
    title: str
    opened_on: Optional[DateOnly] = None


@strawberry.type
class Workspace:
    id: strawberry.ID
    title: str


@strawberry.type
class Query:
    @strawberry.field
    def report(self, info, report_id: strawberry.ID) -> str:
        return report_store.fetch(report_id)

    @strawberry.field
    def search_reports(self, info, term: str) -> list[str]:
        return search_store.search(term)

    @strawberry.field
    def search_owned_reports(self, info, term: str) -> list[str]:
        owner_id = info.context["viewer"].id
        return owner_report_search.search(term, owner_id)

    @strawberry.field
    def workspace(self, info, workspace_id: strawberry.ID) -> Optional[Workspace]:
        return resolve_workspace(info, workspace_id)


@strawberry.type
class Mutation:
    @strawberry.field
    def credit_order(self, info, order_id: strawberry.ID, amount: int) -> str:
        return credit_order(info.context["viewer"], order_id, amount)

    @strawberry.field
    def credit_amount_available(self, info, order_id: strawberry.ID, amount: int) -> bool:
        return can_issue_credit(order_id, amount)


schema = strawberry.Schema(
    query=Query,
    mutation=Mutation,
    extensions=[QueryDepthLimiter(max_depth=8), MaxTokensLimiter(max_token_count=1000)],
)
