from pkg.dao import UserDao


class UserService:
    def __init__(self, dao: UserDao):
        self.dao = dao

    def get(self, name):
        return self.dao.find(name)
