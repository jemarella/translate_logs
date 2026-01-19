import pymssql
import pandas as pd
import xml.etree.ElementTree as ET
import os
import logging
from logging.handlers import RotatingFileHandler
import json
import datetime

def read_xml_values(element, row_data,is_role,count_permissions):

    counter = count_permissions

    for child in element:
        if child.text:
            tag_child = child.tag
            if element.tag == 'Permission' and is_role == True:
                if tag_child == 'ID':
                    tag_child = 'PermissionID'
                tag_child = tag_child + str(counter)
            row_data[tag_child] = child.text
        else:
            if element.tag == 'Permissions' and is_role == True:
                counter = counter + 1

    read_xml_values(child,row_data,is_role,counter)

def setup_logger(log_file):
    """Sets up a logger with a file handler and a rotating file handler.

    Args:
        log_file: The path to the log file.
    """
    logger = logging.getLogger(__name__)
    logger.setLevel(logging.INFO)

    # Create a formatter
    formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')

    # Create a file handler
    file_handler = logging.FileHandler(log_file, mode='a')
    file_handler.setFormatter(formatter)

    # Create a rotating file handler
    rotating_file_handler = RotatingFileHandler(log_file, maxBytes=3 * 1024 * 1024, backupCount=5,mode='a')
    rotating_file_handler.setFormatter(formatter)

    # Add handlers to the logger
    #logger.addHandler(file_handler)  We prefer rotating format
    logger.addHandler(rotating_file_handler)

    return logger

class ConfigFile(Exception):
    pass
class ShapeError(Exception):
    pass
class DBError(Exception):
    pass
class NoChanges(Exception):
    pass


import xml.etree.ElementTree as ET
import pandas as pd
import pymssql

def is_xml(string):
