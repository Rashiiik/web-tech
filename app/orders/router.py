from fastapi import APIRouter, Depends, HTTPException

from app.auth.models import ADMIN, PATIENT, User
from app.core.deps import get_current_user, require_roles, require_scopes
from app.orders.catalogue import tests_service
from app.orders.models import Order
from app.orders.repository import order_repo
from app.orders.schemas import OrderCreate, OrderUpdate

router = APIRouter(prefix="/orders", tags=["orders"])

BOOKED = "booked"
CANCELLED = "cancelled"


def order_to_dict(order: Order) -> dict:
    return {
        "id": order.id,
        "userId": order.user_id,
        "testIds": order.test_ids,
        "slot": order.slot,
        "total": order.total,
        "status": order.status,
    }


def total_for(test_ids: list[int]) -> float:
    """Check every test exists and add up the prices; 400 on an unknown test."""
    total = 0
    for test_id in test_ids:
        test = tests_service.find_by_id(test_id)
        if test is None:
            raise HTTPException(400, f"Unknown test id {test_id}")
        total += test.price
    return total


@router.post("", status_code=201, dependencies=[Depends(require_scopes("orders:write"))])
def create_order(body: OrderCreate, user: User = Depends(require_roles(PATIENT))):
    order = Order(
        id=0,
        user_id=user.id,
        test_ids=body.testIds,
        slot=body.slot,
        total=total_for(body.testIds),
        status=BOOKED,
    )
    return order_to_dict(order_repo.create(order))


@router.get("", dependencies=[Depends(require_scopes("orders:read"))])
def list_orders(user: User = Depends(get_current_user)):
    """Admins see every order; patients see only their own."""
    orders = order_repo.find_all() if user.role == ADMIN else order_repo.find_by_user(user.id)
    return [order_to_dict(o) for o in orders]


def get_order_or_404(order_id: int) -> Order:
    order = order_repo.find_by_id(order_id)
    if order is None:
        raise HTTPException(404, "Order not found")
    return order


def check_owner(order: Order, user: User, allow_admin: bool = False) -> None:
    if order.user_id == user.id or (allow_admin and user.role == ADMIN):
        return
    raise HTTPException(403, "This order belongs to someone else")


@router.get("/{order_id}", dependencies=[Depends(require_scopes("orders:read"))])
def get_order(order_id: int, user: User = Depends(get_current_user)):
    order = get_order_or_404(order_id)
    check_owner(order, user, allow_admin=True)
    return order_to_dict(order)


def check_booked(order: Order) -> None:
    if order.status != BOOKED:
        raise HTTPException(
            409, f"Order is {order.status}; only booked orders can change"
        )


@router.patch("/{order_id}", dependencies=[Depends(require_scopes("orders:write"))])
def update_order(
    order_id: int, body: OrderUpdate, user: User = Depends(get_current_user)
):
    order = get_order_or_404(order_id)
    check_owner(order, user)
    check_booked(order)
    if body.testIds is not None:
        order.total = total_for(body.testIds)
        order.test_ids = body.testIds
    if body.slot is not None:
        order.slot = body.slot
    return order_to_dict(order)


@router.delete("/{order_id}", dependencies=[Depends(require_scopes("orders:write"))])
def cancel_order(order_id: int, user: User = Depends(get_current_user)):
    order = get_order_or_404(order_id)
    check_owner(order, user)
    check_booked(order)
    order.status = CANCELLED
    return order_to_dict(order)
