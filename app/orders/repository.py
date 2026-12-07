from app.db import store
from app.orders.models import Order


class OrderRepository:
    def create(self, order: Order) -> Order:
        order.id = store.next_id(store.orders)
        store.orders.append(order)
        return order

    def find_by_id(self, order_id: int) -> Order | None:
        return next((o for o in store.orders if o.id == order_id), None)

    def find_all(self) -> list[Order]:
        return list(store.orders)

    def find_by_user(self, user_id: int) -> list[Order]:
        return [o for o in store.orders if o.user_id == user_id]


order_repo = OrderRepository()
