from fastapi import Depends, FastAPI

from app.dao import UserDao, get_dao

api = FastAPI()


@api.get("/u")
def u(name: str, dao: UserDao = Depends(get_dao)):
    return dao.find("admin")
